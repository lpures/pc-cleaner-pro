"""
Сканер файловой системы:
  * крупные файлы (>= порога, по умолчанию 100 МБ) на выбранных дисках;
  * крупные папки — «самые глубокие» папки, размер которых >= порога папок
    (чтобы показывать C:\\Users\\me\\Videos\\Movies, а не просто C:\\Users);
  * известные папки кэша/временных файлов (Temp, кэши браузеров, шейдеров…).

Прогресс считается как (просканированные байты / занятое место на дисках).
"""
from __future__ import annotations

import ctypes
import os
import shutil
import threading
from datetime import datetime
from typing import Callable, Optional

from . import knowledge_base as kb
from .activity import file_last_used, ts_to_dt
from .classifier import classify_file
from .models import Importance, ItemKind, ScanItem
from .size_calc import FILE_ATTRIBUTE_REPARSE_POINT, folder_size

DRIVE_FIXED = 3
DRIVE_REMOVABLE = 2

# Папки, которые не обходим вообще (жёсткие ссылки WinSxS удваивают объём и т.п.)
SKIP_DIR_NAMES = {"$recycle.bin", "system volume information", "winsxs", "$windows.~bt", "$windows.~ws"}


def list_drives() -> list[str]:
    """Локальные фиксированные и съёмные диски: ['C:\\', 'D:\\', ...]."""
    drives = []
    mask = ctypes.windll.kernel32.GetLogicalDrives()
    for i in range(26):
        if mask & (1 << i):
            root = f"{chr(65 + i)}:\\"
            if ctypes.windll.kernel32.GetDriveTypeW(root) in (DRIVE_FIXED, DRIVE_REMOVABLE):
                drives.append(root)
    return drives


def disk_usage(drives: list[str]) -> tuple[int, int, int]:
    """(total, used, free) в байтах по списку дисков."""
    t = u = f = 0
    for d in drives:
        try:
            du = shutil.disk_usage(d)
            t, u, f = t + du.total, u + du.used, f + du.free
        except OSError:
            pass
    return t, u, f


class FileScanner:
    def __init__(self, drives: list[str], min_file_mb: int = 100, min_folder_mb: int = 1024,
                 skip_windows: bool = True,
                 progress: Optional[Callable[[int, int, str], None]] = None,
                 on_items: Optional[Callable[[list[ScanItem]], None]] = None,
                 cancel: Optional[threading.Event] = None) -> None:
        self.drives = drives
        self.min_file = min_file_mb * 1024 * 1024
        self.min_folder = min_folder_mb * 1024 * 1024
        self.skip_windows = skip_windows
        self.progress = progress or (lambda d, t, m: None)
        self.on_items = on_items or (lambda items: None)
        self.cancel = cancel or threading.Event()
        self._scanned = 0
        self._total_used = disk_usage(drives)[1] or 1

    # ------------------------------------------------------------------
    def run(self) -> list[ScanItem]:
        results: list[ScanItem] = []
        junk = self._scan_junk()
        results.extend(junk)
        self.on_items(junk)
        junk_paths = {os.path.normcase(j.path) for j in junk}

        for drive in self.drives:
            if self.cancel.is_set():
                break
            files, folders = self._walk_drive(drive, junk_paths)
            results.extend(files)
            results.extend(folders)
            self.on_items(folders)  # файлы уже отданы порциями во время обхода
        return results

    # ------------------------------------------------------------------
    def _scan_junk(self) -> list[ScanItem]:
        items = []
        for label, path, hint in kb.known_junk_folders():
            if self.cancel.is_set():
                break
            self.progress(0, 0, f"Кэш: {label}")
            size = folder_size(path, self.cancel)
            if size < 1024 * 1024:  # меньше 1 МБ — не показываем
                continue
            try:
                last = ts_to_dt(os.stat(path).st_mtime)
            except OSError:
                last = None
            imp = Importance.SAFE if hint == "safe" else Importance.CAUTION
            reason = ("Временные/кэшированные данные — безопасно очищать содержимое"
                      if hint == "safe" else "Можно очищать, но проверьте содержимое")
            items.append(ScanItem(kind=ItemKind.JUNK, name=label, path=path, size=size,
                                  last_used=last, last_used_source="mtime папки",
                                  importance=imp, reason=reason))
        return items

    # ------------------------------------------------------------------
    def _walk_drive(self, drive: str, junk_paths: set[str]) -> tuple[list[ScanItem], list[ScanItem]]:
        """
        Итеративный обход диска. Параллельно копим:
          direct[dir] = (сумма размеров файлов в папке, max(last_used))
        после обхода — агрегация снизу вверх для поиска крупных папок.
        """
        files: list[ScanItem] = []
        batch: list[ScanItem] = []
        direct: dict[str, list] = {}       # path -> [size, last_ts]
        parent_of: dict[str, str] = {}
        windir = os.path.normcase(kb.WINDIR)
        stack = [drive]
        last_report = 0

        while stack:
            if self.cancel.is_set():
                break
            current = stack.pop()
            dir_size, dir_last = 0, 0.0
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            st = entry.stat(follow_symlinks=False)
                            if st.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                                continue  # junction / symlink — пропускаем
                            if entry.is_dir(follow_symlinks=False):
                                lname = entry.name.lower()
                                if lname in SKIP_DIR_NAMES:
                                    continue
                                if self.skip_windows and os.path.normcase(entry.path) == windir:
                                    continue
                                stack.append(entry.path)
                                parent_of[entry.path] = current
                                continue
                            size = st.st_size
                            dir_size += size
                            ts = max(st.st_atime, st.st_mtime)
                            if ts > dir_last:
                                dir_last = ts
                            if size >= self.min_file:
                                item = self._make_file_item(entry.path, size, st)
                                files.append(item)
                                batch.append(item)
                        except OSError:
                            continue
            except OSError:
                continue  # нет доступа
            direct[current] = [dir_size, dir_last]
            self._scanned += dir_size

            # Прогресс и отправка найденного порциями (не чаще, чем раз в ~64 МБ)
            if self._scanned - last_report > 64 * 1024 * 1024:
                last_report = self._scanned
                self.progress(min(self._scanned, self._total_used), self._total_used, current)
                if batch:
                    self.on_items(batch)
                    batch = []
        if batch:
            self.on_items(batch)

        folders = self._aggregate_folders(direct, parent_of, drive, junk_paths)
        return files, folders

    def _make_file_item(self, path: str, size: int, st: os.stat_result) -> ScanItem:
        last, src = file_last_used(st)
        item = ScanItem(kind=ItemKind.FILE, name=os.path.basename(path), path=path,
                        size=size, last_used=last, last_used_source=src)
        classify_file(item)
        return item

    def _aggregate_folders(self, direct: dict, parent_of: dict, drive: str,
                           junk_paths: set[str]) -> list[ScanItem]:
        self.progress(0, 0, f"Агрегация размеров папок на {drive}…")
        total = {p: v[0] for p, v in direct.items()}
        last = {p: v[1] for p, v in direct.items()}
        # Сортируем по глубине (сначала самые глубокие) и поднимаем размеры к родителям
        for p in sorted(total, key=lambda x: x.count("\\"), reverse=True):
            par = parent_of.get(p)
            if par is not None and par in total:
                total[par] += total[p]
                if last[p] > last[par]:
                    last[par] = last[p]

        # Папка «крупная», если >= порога и ни одна её подпапка сама не >= порога
        big = {p for p, s in total.items() if s >= self.min_folder}
        has_big_child = {parent_of[p] for p in big if p in parent_of}
        items = []
        for p in big - has_big_child:
            if p.rstrip("\\") == drive.rstrip("\\") or os.path.normcase(p) in junk_paths:
                continue
            item = ScanItem(kind=ItemKind.FOLDER, name=os.path.basename(p) or p, path=p,
                            size=total[p], last_used=ts_to_dt(last[p]),
                            last_used_source="файлы внутри")
            classify_file(item)
            if kb.is_protected_root(p):
                item.importance, item.reason = Importance.CRITICAL, "Корневая системная/пользовательская папка"
            items.append(item)
        return items

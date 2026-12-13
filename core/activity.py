"""
Определение даты последнего использования.

Источники (в порядке достоверности):
1. Prefetch (C:\\Windows\\Prefetch\\EXE-HASH.pf) — время изменения .pf ≈ время
   последнего запуска exe. Требует прав администратора для чтения папки.
2. UserAssist (HKCU\\...\\Explorer\\UserAssist\\{GUID}\\Count) — запуски через
   Проводник/меню Пуск/ярлыки. Имена закодированы ROT13, в данных — FILETIME.
3. atime/mtime файлов — NTFS обновляет время доступа не всегда
   (см. `fsutil behavior query disablelastaccess`), поэтому это fallback.
"""
from __future__ import annotations

import codecs
import os
import re
import struct
import threading
import winreg
from datetime import datetime, timedelta, timezone

from .knowledge_base import WINDIR

_EPOCH_AS_FILETIME = 116444736000000000


def filetime_to_dt(ft: int) -> datetime | None:
    if ft <= 0:
        return None
    try:
        return datetime(1601, 1, 1) + timedelta(microseconds=ft // 10)
    except OverflowError:
        return None


def ts_to_dt(ts: float) -> datetime | None:
    try:
        return datetime.fromtimestamp(ts) if ts > 0 else None
    except (OSError, OverflowError, ValueError):
        return None


class ActivityIndex:
    """
    Индекс активности, собирается один раз за сканирование:
      by_exe  : имя exe (lower) -> (datetime, источник)
      by_path : полный путь exe (lower) -> (datetime, источник)
    """

    _KNOWN_FOLDER_GUIDS = {
        # UserAssist заменяет пути на GUID известных папок
        "{6D809377-6AF0-444B-8957-A3773F02200E}": os.environ.get("ProgramW6432", r"C:\Program Files"),
        "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": WINDIR,
        "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": os.path.join(WINDIR, "System32"),
        "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": os.path.join(WINDIR, "SysWOW64"),
    }

    def __init__(self) -> None:
        self.by_exe: dict[str, tuple[datetime, str]] = {}
        self.by_path: dict[str, tuple[datetime, str]] = {}
        self.prefetch_available = False
        self._lock = threading.Lock()

    def _put(self, exe_path_or_name: str, dt: datetime | None, source: str) -> None:
        if not dt:
            return
        key_name = os.path.basename(exe_path_or_name).lower()
        cur = self.by_exe.get(key_name)
        if not cur or dt > cur[0]:
            self.by_exe[key_name] = (dt, source)
        if "\\" in exe_path_or_name:
            key_path = os.path.normcase(exe_path_or_name)
            cur = self.by_path.get(key_path)
            if not cur or dt > cur[0]:
                self.by_path[key_path] = (dt, source)

    # ---------------- Prefetch ----------------
    def load_prefetch(self) -> None:
        folder = os.path.join(WINDIR, "Prefetch")
        rx = re.compile(r"^(.+?)-[0-9A-F]{8}\.pf$", re.I)
        try:
            with os.scandir(folder) as it:
                for e in it:
                    m = rx.match(e.name)
                    if m:
                        self._put(m.group(1), ts_to_dt(e.stat().st_mtime), "Prefetch")
                        self.prefetch_available = True
        except OSError:
            # Нет прав администратора или Prefetch отключён
            pass

    # ---------------- UserAssist ----------------
    def load_userassist(self) -> None:
        base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
        try:
            root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, base)
        except OSError:
            return
        with root:
            i = 0
            while True:
                try:
                    guid = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    count = winreg.OpenKey(root, guid + r"\Count")
                except OSError:
                    continue
                with count:
                    j = 0
                    while True:
                        try:
                            name, data, _ = winreg.EnumValue(count, j)
                        except OSError:
                            break
                        j += 1
                        # Формат Win7+: 72 байта, FILETIME последнего запуска по смещению 60
                        if not isinstance(data, bytes) or len(data) < 68:
                            continue
                        decoded = codecs.decode(name, "rot_13")
                        for g, real in self._KNOWN_FOLDER_GUIDS.items():
                            if decoded.upper().startswith(g):
                                decoded = real + decoded[len(g):]
                                break
                        if not decoded.lower().endswith(".exe"):
                            continue
                        ft = struct.unpack_from("<Q", data, 60)[0]
                        self._put(decoded, filetime_to_dt(ft), "UserAssist")

    def build(self) -> "ActivityIndex":
        self.load_prefetch()
        self.load_userassist()
        return self

    # ---------------- Запросы ----------------
    def lookup_exe(self, exe_path: str) -> tuple[datetime, str] | None:
        hit = self.by_path.get(os.path.normcase(exe_path))
        by_name = self.by_exe.get(os.path.basename(exe_path).lower())
        candidates = [x for x in (hit, by_name) if x]
        return max(candidates, key=lambda x: x[0]) if candidates else None

    def lookup_folder(self, folder: str, exe_names: list[str]) -> tuple[datetime, str] | None:
        """Последний запуск любого exe из папки программы."""
        best = None
        for exe in exe_names:
            r = self.lookup_exe(os.path.join(folder, exe))
            if r and (best is None or r[0] > best[0]):
                best = r
        # Плюс пути из UserAssist, лежащие внутри папки
        nf = os.path.normcase(folder).rstrip("\\") + "\\"
        for p, r in self.by_path.items():
            if p.startswith(nf) and (best is None or r[0] > best[0]):
                best = r
        return best


def file_last_used(st: os.stat_result) -> tuple[datetime | None, str]:
    """Для файла: max(atime, mtime) — atime может быть отключён в NTFS."""
    a, m = st.st_atime, st.st_mtime
    if a >= m:
        return ts_to_dt(a), "atime"
    return ts_to_dt(m), "mtime"

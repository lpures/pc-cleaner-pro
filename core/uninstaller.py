"""
Модуль безопасного удаления.

Принципы безопасности:
  * Любое удаление проходит через is_safe_to_delete() — CRITICAL-пути,
    корни дисков и системные корневые папки удалить невозможно в принципе.
  * Файлы и папки по умолчанию отправляются в Корзину (SHFileOperationW + FOF_ALLOWUNDO).
  * Перед удалением веток реестра делается резервная копия (.reg) в папку backups/.
  * «Хвосты» ищутся только по точному совпадению имени папки/ключа.
"""
from __future__ import annotations

import ctypes
import os
import re
import shutil
import subprocess
import sys
import winreg
from ctypes import wintypes
from dataclasses import dataclass
from datetime import datetime

from . import knowledge_base as kb
from .app_scanner import _exe_from_command, find_related_folders, normalize_app_name
from .models import Importance, ItemKind, ScanItem
from .size_calc import folder_size

CREATE_NO_WINDOW = 0x08000000
if getattr(sys, "frozen", False):
    BACKUP_DIR = os.path.join(os.path.dirname(sys.executable), "backups")
else:
    BACKUP_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backups")

_HIVES = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}


# ---------------------------------------------------------------------------
# Защита
# ---------------------------------------------------------------------------
def is_safe_to_delete(path: str) -> tuple[bool, str]:
    if not path:
        return False, "Пустой путь"
    norm = os.path.normpath(path)
    if len(norm.rstrip("\\")) <= 2:
        return False, "Нельзя удалить корень диска"
    if kb.is_protected_root(norm):
        return False, "Системная корневая папка защищена"
    if kb.is_critical_path(norm) and not any(
            kb.is_under(norm, p) for p in (os.path.join(kb.WINDIR, "Temp"),
                                           os.path.join(kb.WINDIR, "SoftwareDistribution", "Download"),
                                           os.path.join(kb.WINDIR, "LiveKernelReports"))):
        return False, "Путь находится в системном каталоге Windows"
    if os.path.basename(norm).lower() in kb.CRITICAL_FILE_NAMES:
        return False, "Системный файл"
    return True, ""


# ---------------------------------------------------------------------------
# Корзина через Shell API
# ---------------------------------------------------------------------------
class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT),
                ("pFrom", wintypes.LPCWSTR), ("pTo", wintypes.LPCWSTR),
                ("fFlags", ctypes.c_ushort), ("fAnyOperationsAborted", wintypes.BOOL),
                ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", wintypes.LPCWSTR)]
    if ctypes.sizeof(ctypes.c_void_p) == 4:   # в 32-битной Windows структура упакована
        _pack_ = 1


FO_DELETE = 3
FOF_SILENT, FOF_NOCONFIRMATION, FOF_ALLOWUNDO, FOF_NOERRORUI = 0x4, 0x10, 0x40, 0x400


def send_to_recycle_bin(path: str) -> bool:
    op = SHFILEOPSTRUCTW()
    op.wFunc = FO_DELETE
    op.pFrom = os.path.abspath(path) + "\0"          # строка должна оканчиваться двумя \0
    op.fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI
    rc = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    return rc == 0 and not op.fAnyOperationsAborted and not os.path.exists(path)


def _remove_permanently(path: str) -> None:
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path, ignore_errors=True)
    else:
        try:
            os.chmod(path, 0o666)   # снимаем «только чтение»
        except OSError:
            pass
        os.remove(path)


def clear_folder_contents(path: str) -> tuple[int, int]:
    """Очищает содержимое папки (Temp/кэш). Заблокированные файлы пропускаются.
    Возвращает (освобождено_байт, пропущено_элементов)."""
    before = folder_size(path)
    skipped = 0
    try:
        entries = list(os.scandir(path))
    except OSError:
        return 0, 1
    for e in entries:
        try:
            _remove_permanently(e.path)
        except OSError:
            pass
        if os.path.exists(e.path):
            skipped += 1  # файл занят другим процессом — это нормально для Temp
    return max(0, before - folder_size(path)), skipped


def delete_item_files(item: ScanItem, permanent: bool = False) -> tuple[bool, str]:
    """Удаление файла / папки / очистка кэша."""
    ok, why = is_safe_to_delete(item.path)
    if not ok or item.importance == Importance.CRITICAL:
        return False, why or "Элемент помечен как критичный"
    if not os.path.exists(item.path):
        return False, "Путь уже не существует"
    try:
        if item.kind == ItemKind.JUNK:
            freed, skipped = clear_folder_contents(item.path)
            msg = f"Очищено: {freed / 1048576:.1f} МБ"
            return True, msg + (f", пропущено занятых файлов: {skipped}" if skipped else "")
        if permanent:
            _remove_permanently(item.path)
            return not os.path.exists(item.path), "Удалено навсегда"
        if send_to_recycle_bin(item.path):
            return True, "Перемещено в Корзину"
        return False, "Не удалось переместить в Корзину (файл занят или нет прав)"
    except OSError as e:
        return False, str(e)


# ---------------------------------------------------------------------------
# Деинсталляция программ
# ---------------------------------------------------------------------------
def build_uninstall_command(item: ScanItem) -> str:
    cmd = item.uninstall_string.strip()
    # MsiExec.exe /I{GUID} открывает «изменение», нам нужно /X{GUID} — удаление
    m = re.match(r'^"?msiexec(\.exe)?"?\s+/[IX]\s*(\{[0-9A-F\-]+\})', cmd, re.I)
    if m:
        return f"MsiExec.exe /X{m.group(2)}"
    return cmd


def run_uninstaller(item: ScanItem) -> tuple[int, str]:
    """Запускает штатный деинсталлятор и ждёт его завершения (вызывать из рабочего потока)."""
    if item.importance == Importance.CRITICAL:
        return -1, "Удаление критичных компонентов заблокировано"
    try:
        if item.kind == ItemKind.UWP:
            ps = f"Remove-AppxPackage -Package '{item.package_full_name}'"
            p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                               capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=600)
            err = p.stderr.decode(errors="replace").strip()
            return p.returncode, err or "Пакет удалён"
        cmd = os.path.expandvars(build_uninstall_command(item))
        if not cmd:
            return -1, "У программы нет UninstallString"
        try:
            # Строку передаём как есть: CreateProcess корректно разбирает и пути без кавычек
            proc = subprocess.Popen(cmd, shell=False)
            rc = proc.wait()
        except OSError as e:
            if getattr(e, "winerror", None) != 740:   # 740 = требуется повышение прав
                raise
            rc = _run_elevated_and_wait(cmd)
        return rc, f"Деинсталлятор завершился с кодом {rc}"
    except (OSError, subprocess.SubprocessError) as e:
        return -1, str(e)


def _run_elevated_and_wait(cmd: str) -> int:
    """Запуск с UAC-запросом через ShellExecuteEx(runas) + ожидание процесса."""
    exe = _exe_from_command(cmd)
    s = cmd.strip().lstrip('"')
    args = s[len(exe):].lstrip('" ') if s.lower().startswith(exe.lower()) else ""

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                    ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
                    ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                    ("hIcon", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = 0x40  # SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb, sei.lpFile, sei.lpParameters, sei.nShow = "runas", exe, args, 1
    if not ctypes.windll.shell32.ShellExecuteExW(ctypes.byref(sei)) or not sei.hProcess:
        return -1
    k32 = ctypes.windll.kernel32
    k32.WaitForSingleObject(sei.hProcess, 0xFFFFFFFF)
    code = wintypes.DWORD()
    k32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
    k32.CloseHandle(sei.hProcess)
    return code.value


# ---------------------------------------------------------------------------
# Поиск и удаление «хвостов»
# ---------------------------------------------------------------------------
@dataclass
class Leftover:
    kind: str           # "folder" | "registry"
    path: str           # путь к папке или "HKCU\\Software\\X"
    size: int = 0
    view: int = 0       # WOW64-представление для реестра
    note: str = ""

    @property
    def display(self) -> str:
        return self.path


def _reg_exists(hive: str, subkey: str, view: int) -> bool:
    try:
        winreg.CloseKey(winreg.OpenKey(_HIVES[hive], subkey, 0, winreg.KEY_READ | view))
        return True
    except OSError:
        return False


def find_leftovers(item: ScanItem) -> list[Leftover]:
    res: list[Leftover] = []
    seen: set[str] = set()

    def add_folder(p: str, note: str):
        if p and os.path.isdir(p) and os.path.normcase(p) not in seen and is_safe_to_delete(p)[0]:
            seen.add(os.path.normcase(p))
            res.append(Leftover("folder", p, folder_size(p), note=note))

    # 1. Папки
    if item.kind == ItemKind.UWP:
        for rp in item.related_paths:
            add_folder(rp, "Данные UWP-приложения")
        return res

    add_folder(item.path, "Папка установки")
    for rp in item.related_paths + find_related_folders(item.name, item.publisher, item.path):
        add_folder(rp, "Данные приложения")
    short = normalize_app_name(item.name)
    if short and short.lower() not in kb.GENERIC_VENDOR_DIRS and len(short) >= 3:
        for base in (kb.PROGRAM_FILES, kb.PROGRAM_FILES_X86,
                     os.path.join(kb.LOCALAPPDATA, "Programs")):
            add_folder(os.path.join(base, short), "Папка в Program Files")

    # 2. Реестр
    if item.registry_key and _reg_exists(item.registry_hive, item.registry_key, item.registry_view):
        res.append(Leftover("registry", f"{item.registry_hive}\\{item.registry_key}",
                            view=item.registry_view, note="Запись в списке установленных программ"))
    pub = normalize_app_name(re.sub(r",?\s*(inc|llc|ltd|gmbh|corp(oration)?|co)\.?$", "",
                                    item.publisher or "", flags=re.I))
    names = {short, item.name.strip()} - {""}
    for hive in ("HKCU", "HKLM"):
        for view in ((0,) if hive == "HKCU" else (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)):
            for n in names:
                if n.lower() in kb.GENERIC_VENDOR_DIRS or len(n) < 3:
                    continue
                candidates = [f"Software\\{n}"]
                if pub and pub.lower() != n.lower():
                    candidates.append(f"Software\\{pub}\\{n}")
                for sk in candidates:
                    full = f"{hive}\\{sk}|{view}"
                    if full.lower() not in seen and _reg_exists(hive, sk, view):
                        seen.add(full.lower())
                        res.append(Leftover("registry", f"{hive}\\{sk}", view=view,
                                            note="Настройки программы в реестре"))
    return res


def _delete_reg_tree(root, subkey: str, view: int) -> None:
    with winreg.OpenKey(root, subkey, 0, winreg.KEY_ALL_ACCESS | view) as k:
        while True:
            try:
                child = winreg.EnumKey(k, 0)
            except OSError:
                break
            _delete_reg_tree(root, f"{subkey}\\{child}", view)
    winreg.DeleteKeyEx(root, subkey, view, 0)


def _export_reg(full_path: str, view: int) -> str:
    os.makedirs(BACKUP_DIR, exist_ok=True)
    safe = re.sub(r"[^\w\-]+", "_", full_path)[:120]
    out = os.path.join(BACKUP_DIR, f"{datetime.now():%Y%m%d_%H%M%S}_{safe}.reg")
    args = ["reg", "export", full_path, out, "/y"]
    if view == winreg.KEY_WOW64_32KEY:
        args.append("/reg:32")
    elif view == winreg.KEY_WOW64_64KEY:
        args.append("/reg:64")
    subprocess.run(args, capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=60)
    return out


def delete_leftovers(leftovers: list[Leftover]) -> list[tuple[Leftover, bool, str]]:
    results = []
    for lo in leftovers:
        try:
            if lo.kind == "folder":
                ok, why = is_safe_to_delete(lo.path)
                if not ok:
                    results.append((lo, False, why))
                    continue
                ok = send_to_recycle_bin(lo.path)
                results.append((lo, ok, "В Корзине" if ok else "Не удалось (файлы заняты?)"))
            else:
                hive, sub = lo.path.split("\\", 1)
                if sub.rstrip("\\").lower() in ("software", "software\\microsoft"):
                    results.append((lo, False, "Защищённая ветка"))
                    continue
                backup = _export_reg(lo.path, lo.view)
                _delete_reg_tree(_HIVES[hive], sub, lo.view)
                results.append((lo, True, f"Удалено (резервная копия: {os.path.basename(backup)})"))
        except OSError as e:
            results.append((lo, False, str(e)))
    return results

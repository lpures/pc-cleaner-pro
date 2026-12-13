"""
Сканер установленных приложений:
  * Win32-программы из веток реестра Uninstall (HKLM 64/32 бит + HKCU)
  * UWP / Microsoft Store пакеты (через PowerShell Get-AppxPackage)
  * Для каждой программы: размер (папка установки + AppData/ProgramData),
    главный exe, цифровая подпись, дата последнего запуска, статус важности.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import winreg
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Callable, Optional

from . import knowledge_base as kb
from .activity import ActivityIndex, ts_to_dt
from .classifier import classify_app, classify_uwp
from .models import ItemKind, ScanItem
from .signature import verify_signature
from .size_calc import folder_size

ProgressCb = Callable[[int, int, str], None]   # (done, total, message)

UNINSTALL_PATH = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
CREATE_NO_WINDOW = 0x08000000

_REG_SOURCES = [
    ("HKLM", winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
    ("HKLM", winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
    ("HKCU", winreg.HKEY_CURRENT_USER, 0),
]


# ---------------------------------------------------------------------------
# Вспомогательные функции
# ---------------------------------------------------------------------------
def _reg_value(key, name: str, default=None):
    try:
        return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return default


def normalize_app_name(name: str) -> str:
    """'7-Zip 23.01 (x64 edition)' -> '7-Zip' ; используется для поиска хвостов."""
    n = re.sub(r"\(.*?\)|\[.*?\]", " ", name)
    n = re.sub(r"\b(x64|x86|64-bit|32-bit|amd64|win64|win32)\b", " ", n, flags=re.I)
    n = re.sub(r"\s+v?\d+(\.\d+)+.*$", "", n.strip())
    n = re.sub(r"\s+\d{4}$", "", n)  # 'Something 2022'
    return re.sub(r"\s{2,}", " ", n).strip(" -_.,")


def _exe_from_command(cmd: str) -> str:
    """Извлекает путь к exe из строки вида '"C:\\path\\app.exe",0' или 'C:\\x\\un.exe /S'."""
    if not cmd:
        return ""
    cmd = cmd.strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        return cmd[1:end] if end > 0 else ""
    m = re.match(r"^(.+?\.exe)", cmd, re.I)
    return m.group(1) if m else cmd.split(",")[0]


def _safe_install_dir(path: str) -> str:
    """Отбрасывает «плохие» пути установки (корни Program Files, Windows и т.п.)."""
    if not path:
        return ""
    path = path.strip().strip('"').rstrip("\\")
    if not os.path.isdir(path) or kb.is_protected_root(path):
        return ""
    if kb.is_under(path, kb.WINDIR):
        return ""
    if os.path.basename(path).lower() in kb.GENERIC_VENDOR_DIRS:
        return ""
    return path


def find_related_folders(name: str, publisher: str, install_dir: str) -> list[str]:
    """
    Ищет папки данных программы в AppData/LocalAppData/LocalLow/ProgramData.
    Используется ТОЛЬКО точное совпадение имени папки (без «нечёткого» поиска),
    чтобы не зацепить чужие данные.
    """
    names = {normalize_app_name(name).lower(), name.lower()}
    if install_dir:
        names.add(os.path.basename(install_dir).lower())
    names = {n for n in names if len(n) >= 3 and n not in kb.GENERIC_VENDOR_DIRS}
    pub = normalize_app_name(re.sub(r",?\s*(inc|llc|ltd|gmbh|corp(oration)?|co)\.?$", "",
                                    publisher or "", flags=re.I)).lower()

    bases = [kb.APPDATA, kb.LOCALAPPDATA, kb.PROGRAM_DATA,
             os.path.join(os.path.dirname(kb.LOCALAPPDATA), "LocalLow") if kb.LOCALAPPDATA else ""]
    found: list[str] = []
    for base in filter(None, bases):
        for n in names:
            candidates = [os.path.join(base, n)]
            if pub and pub != n:
                candidates.append(os.path.join(base, pub, n))
            for c in candidates:
                if os.path.isdir(c) and not kb.is_protected_root(c) and not kb.is_critical_path(c):
                    if not install_dir or not kb.is_under(c, install_dir):
                        found.append(c)
    # убираем дубли (регистр букв) и вложенные
    uniq: list[str] = []
    for p in sorted({os.path.normcase(x): x for x in found}.values(), key=len):
        if not any(kb.is_under(p, u) for u in uniq):
            uniq.append(p)
    return uniq


def _pick_main_exe(install_dir: str, exes: list[str], display_icon: str, name: str) -> str:
    icon_exe = _exe_from_command(display_icon)
    if icon_exe.lower().endswith(".exe") and os.path.isfile(icon_exe) \
            and "unins" not in os.path.basename(icon_exe).lower():
        return icon_exe
    if not install_dir or not exes:
        return ""
    norm = re.sub(r"[^a-z0-9]", "", normalize_app_name(name).lower())
    skip = ("unins", "uninst", "update", "crash", "helper", "setup", "install", "report")
    best, best_score = "", -1
    for rel in exes:
        base = os.path.basename(rel).lower()
        if any(s in base for s in skip):
            continue
        stem = re.sub(r"[^a-z0-9]", "", base[:-4])
        score = 0
        if stem and (stem in norm or norm in stem):
            score += 10
        score -= rel.count(os.sep)  # ближе к корню — лучше
        if score > best_score:
            best, best_score = rel, score
    return os.path.join(install_dir, best) if best else ""


# ---------------------------------------------------------------------------
# Win32-программы
# ---------------------------------------------------------------------------
def read_registry_apps() -> list[tuple[ScanItem, dict]]:
    """Читает ветки Uninstall. Возвращает (ScanItem, сырые_поля)."""
    result: dict[tuple[str, str], tuple[ScanItem, dict]] = {}
    for hive_name, hive, view in _REG_SOURCES:
        try:
            root = winreg.OpenKey(hive, UNINSTALL_PATH, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    k = winreg.OpenKey(root, sub, 0, winreg.KEY_READ | view)
                except OSError:
                    continue
                with k:
                    name = _reg_value(k, "DisplayName")
                    if not name or _reg_value(k, "ParentKeyName"):
                        continue  # нет имени или это обновление/патч другой программы
                    if str(_reg_value(k, "ReleaseType", "")).lower() in ("update", "hotfix", "security update"):
                        continue
                    raw = {
                        "system_component": _reg_value(k, "SystemComponent", 0) == 1,
                        "estimated_kb": _reg_value(k, "EstimatedSize", 0) or 0,
                        "display_icon": _reg_value(k, "DisplayIcon", "") or "",
                        "install_date": _reg_value(k, "InstallDate", "") or "",
                        "quiet_uninstall": _reg_value(k, "QuietUninstallString", "") or "",
                        "view": view,
                    }
                    item = ScanItem(
                        kind=ItemKind.APP,
                        name=str(name).strip(),
                        path=str(_reg_value(k, "InstallLocation", "") or ""),
                        publisher=str(_reg_value(k, "Publisher", "") or ""),
                        version=str(_reg_value(k, "DisplayVersion", "") or ""),
                        uninstall_string=str(_reg_value(k, "UninstallString", "") or ""),
                        registry_hive=hive_name,
                        registry_key=UNINSTALL_PATH + "\\" + sub,
                        registry_view=view,
                    )
                    key = (item.name.lower(), item.version)
                    if key not in result:
                        result[key] = (item, raw)
    return list(result.values())


def _enrich_app(item: ScanItem, raw: dict, activity: ActivityIndex,
                cancel: threading.Event) -> ScanItem:
    # 1. Папка установки (из реестра, либо из DisplayIcon/UninstallString)
    install_dir = _safe_install_dir(item.path)
    if not install_dir:
        for src in (raw["display_icon"], item.uninstall_string):
            exe = _exe_from_command(src)
            if exe and "msiexec" not in exe.lower() and os.path.isfile(exe):
                install_dir = _safe_install_dir(os.path.dirname(exe))
                if install_dir:
                    break
    item.path = install_dir

    # 2. Размер: папка установки + связанные папки данных
    exes: list[str] = []
    size = folder_size(install_dir, cancel, collect_exes=exes) if install_dir else raw["estimated_kb"] * 1024
    item.related_paths = find_related_folders(item.name, item.publisher, install_dir)
    for rp in item.related_paths:
        size += folder_size(rp, cancel)
    item.size = size

    # 3. Главный exe. ВАЖНО: atime читаем ДО проверки подписи — чтение файла
    #    при проверке подписи само обновляет время последнего доступа.
    item.main_exe = _pick_main_exe(install_dir, exes, raw["display_icon"], item.name)
    exe_atime = None
    if item.main_exe:
        try:
            exe_atime = ts_to_dt(os.stat(item.main_exe).st_atime)
        except OSError:
            pass
        _, item.signer = verify_signature(item.main_exe)

    # 4. Последний запуск: Prefetch / UserAssist, затем atime главного exe
    hit = activity.lookup_folder(install_dir, [os.path.basename(e) for e in exes]) if install_dir else None
    if hit:
        item.last_used, item.last_used_source = hit
    elif exe_atime:
        item.last_used, item.last_used_source = exe_atime, "atime exe"
    if item.last_used is None and raw["install_date"]:
        try:
            item.last_used = datetime.strptime(str(raw["install_date"])[:8], "%Y%m%d")
            item.last_used_source = "дата установки"
        except ValueError:
            pass

    # 5. Статус важности
    classify_app(item, raw["system_component"])
    return item


# ---------------------------------------------------------------------------
# UWP / Microsoft Store
# ---------------------------------------------------------------------------
_PS_UWP = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "Get-AppxPackage | Where-Object { -not $_.IsResourcePackage -and -not $_.IsBundle } | "
    "Select-Object Name,PackageFullName,PackageFamilyName,InstallLocation,Publisher,Version,"
    "@{n='Sig';e={\"$($_.SignatureKind)\"}},IsFramework,NonRemovable | ConvertTo-Json -Compress"
)


def read_uwp_packages() -> list[dict]:
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _PS_UWP],
            capture_output=True, timeout=120, creationflags=CREATE_NO_WINDOW,
        ).stdout.decode("utf-8", errors="replace").strip()
        if not out:
            return []
        data = json.loads(out)
        return data if isinstance(data, list) else [data]
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []


def _publisher_cn(publisher: str) -> str:
    m = re.search(r"CN=([^,]+)", publisher or "")
    return m.group(1).strip('"') if m else (publisher or "")


def _enrich_uwp(pkg: dict, cancel: threading.Event) -> ScanItem:
    item = ScanItem(
        kind=ItemKind.UWP,
        name=pkg.get("Name", ""),
        path=pkg.get("InstallLocation") or "",
        publisher=_publisher_cn(pkg.get("Publisher", "")),
        version=pkg.get("Version", ""),
        package_full_name=pkg.get("PackageFullName", ""),
    )
    size = folder_size(item.path, cancel) if item.path else 0
    data_dir = os.path.join(kb.LOCALAPPDATA, "Packages", pkg.get("PackageFamilyName", ""))
    if pkg.get("PackageFamilyName") and os.path.isdir(data_dir):
        item.related_paths = [data_dir]
        size += folder_size(data_dir, cancel)
        # settings.dat обновляется при запуске приложения — хорошая эвристика
        for probe in (os.path.join(data_dir, "Settings", "settings.dat"), data_dir):
            try:
                item.last_used = ts_to_dt(os.stat(probe).st_mtime)
                item.last_used_source = "settings.dat" if probe.endswith(".dat") else "папка данных"
                break
            except OSError:
                continue
    item.size = size
    classify_uwp(item, str(pkg.get("Sig", "")), bool(pkg.get("IsFramework")),
                 bool(pkg.get("NonRemovable")))
    return item


# ---------------------------------------------------------------------------
# Публичная точка входа
# ---------------------------------------------------------------------------
def scan_applications(progress: Optional[ProgressCb] = None,
                      cancel: Optional[threading.Event] = None,
                      include_uwp: bool = True,
                      workers: int = 8) -> list[ScanItem]:
    cancel = cancel or threading.Event()
    report = progress or (lambda d, t, m: None)

    report(0, 0, "Индексация Prefetch и UserAssist…")
    activity = ActivityIndex().build()

    report(0, 0, "Чтение реестра Uninstall…")
    reg_apps = read_registry_apps()
    uwp = []
    if include_uwp:
        report(0, 0, "Получение списка пакетов Microsoft Store…")
        uwp = read_uwp_packages()

    total = len(reg_apps) + len(uwp)
    items: list[ScanItem] = []
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_enrich_app, it, raw, activity, cancel): it.name for it, raw in reg_apps}
        futures.update({pool.submit(_enrich_uwp, p, cancel): p.get("Name", "") for p in uwp})
        for fut in as_completed(futures):
            done += 1
            if cancel.is_set():
                break
            try:
                items.append(fut.result())
            except Exception as exc:  # одна сбойная запись не должна ронять сканирование
                print(f"[apps] ошибка для {futures[fut]}: {exc}")
            report(done, total, f"Анализ: {futures[fut]}")
    return items

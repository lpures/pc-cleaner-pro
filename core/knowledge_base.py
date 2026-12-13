"""
Локальная база знаний: списки критичных путей, имён, издателей и шаблонов.

Это «мозг» классификатора. Правила намеренно консервативны:
лучше пометить что-то как «Осторожно», чем дать удалить драйвер.
Расширяйте списки под свои нужды.
"""
from __future__ import annotations

import os
import re

WINDIR = os.environ.get("WINDIR", r"C:\Windows")
SYSTEM_DRIVE = os.environ.get("SystemDrive", "C:")
PROGRAM_FILES = os.environ.get("ProgramFiles", r"C:\Program Files")
PROGRAM_FILES_X86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
PROGRAM_DATA = os.environ.get("ProgramData", r"C:\ProgramData")
APPDATA = os.environ.get("APPDATA", "")
LOCALAPPDATA = os.environ.get("LOCALAPPDATA", "")
USERPROFILE = os.environ.get("USERPROFILE", "")
TEMP = os.environ.get("TEMP", "")


def _norm(p: str) -> str:
    return os.path.normcase(os.path.normpath(p)) if p else ""


# ---------------------------------------------------------------------------
# 1. Пути, удаление чего-либо внутри которых ЗАПРЕЩЕНО (Красный)
# ---------------------------------------------------------------------------
CRITICAL_PATHS = [_norm(p) for p in (
    WINDIR,
    os.path.join(SYSTEM_DRIVE + "\\", "System Volume Information"),
    os.path.join(SYSTEM_DRIVE + "\\", "Recovery"),
    os.path.join(SYSTEM_DRIVE + "\\", "Boot"),
    os.path.join(SYSTEM_DRIVE + "\\", "EFI"),
    os.path.join(PROGRAM_FILES, "WindowsApps"),
    os.path.join(PROGRAM_FILES, "Windows Defender"),
    os.path.join(PROGRAM_FILES, "Windows NT"),
    os.path.join(PROGRAM_FILES, "Common Files", "microsoft shared"),
    os.path.join(PROGRAM_FILES_X86, "Windows Defender"),
    os.path.join(PROGRAM_FILES_X86, "Microsoft", "EdgeWebView"),
    os.path.join(PROGRAM_DATA, "Microsoft", "Windows Defender"),
    os.path.join(PROGRAM_DATA, "Microsoft", "Crypto"),
) if p]

# Пути, которые нельзя удалять ЦЕЛИКОМ (сами корни), даже если внутри можно чистить
PROTECTED_ROOTS = {_norm(p) for p in (
    SYSTEM_DRIVE + "\\", WINDIR, PROGRAM_FILES, PROGRAM_FILES_X86, PROGRAM_DATA,
    APPDATA, LOCALAPPDATA, USERPROFILE, os.path.dirname(USERPROFILE) if USERPROFILE else "",
    os.path.join(LOCALAPPDATA, "Programs") if LOCALAPPDATA else "",
    os.path.join(USERPROFILE, "Documents") if USERPROFILE else "",
    os.path.join(USERPROFILE, "Desktop") if USERPROFILE else "",
    os.path.join(USERPROFILE, "Downloads") if USERPROFILE else "",
    os.path.join(PROGRAM_FILES, "Common Files"),
    os.path.join(PROGRAM_FILES_X86, "Common Files"),
) if p}

# Системные файлы в корне диска
CRITICAL_FILE_NAMES = {
    "pagefile.sys", "hiberfil.sys", "swapfile.sys", "bootmgr", "bootnxt",
    "ntldr", "dumpstack.log.tmp", "memory.dmp",
}

# ---------------------------------------------------------------------------
# 2. Шаблоны имён программ
# ---------------------------------------------------------------------------
CRITICAL_APP_PATTERNS = [re.compile(p, re.I) for p in (
    r"microsoft visual c\+\+ .*redistributable",
    r"microsoft visual c\+\+ \d{4}.*runtime",
    r"microsoft \.net( framework| runtime| desktop runtime| host)",
    r"^\.net ",
    r"microsoft asp\.net core",
    r"windows desktop runtime",
    r"directx",
    r"microsoft edge webview2",
    r"microsoft update health tools",
    r"windows (sdk|driver kit|software development kit)",
    r"\bdriver\b", r"драйвер",
    r"chipset", r"intel.*management engine", r"intel.*(serial io|rapid storage|graphics)",
    r"amd (chipset|software|radeon)", r"nvidia (graphics driver|physx|hd audio|usb)",
    r"realtek .*(audio|card reader|ethernet|lan)",
    r"vulkan run ?time", r"openal", r"microsoft xna framework",
    r"windows (defender|security)", r"microsoft gameinput",
    r"bonjour", r"microsoft odbc driver", r"microsoft ole db",
)]

CAUTION_APP_PATTERNS = [re.compile(p, re.I) for p in (
    r"\bjava\b", r"\bjre\b", r"\bjdk\b", r"python \d", r"\bnode\.?js\b",
    r"onedrive", r"microsoft edge$", r"microsoft edge update",
    r"antivirus", r"kaspersky", r"\beset\b", r"avast", r"\bavg\b", r"bitdefender", r"malwarebytes",
    r"\bvpn\b", r"openvpn", r"wireguard", r"tap-windows",
    r"logitech", r"razer", r"corsair", r"steelseries", r"\basus\b", r"\bmsi\b", r"armoury",
    r"dolby", r"\bwaves\b", r"synaptics", r"\belan\b", r"\bdell\b", r"^hp\b", r"lenovo",
    r"\bupdate(r| service)?\b", r"\bservice\b", r"\bhelper\b", r"\bruntime\b", r"\bsdk\b",
    r"microsoft office", r"microsoft 365", r"teams machine-wide",
    r"vmware", r"virtualbox", r"hyper-v", r"wsl", r"docker",
    r"^git\b", r"visual studio", r"build tools",
)]

# Издатели (из реестра или подписи), которые повышают уровень важности
CRITICAL_PUBLISHERS = [re.compile(p, re.I) for p in (
    r"^microsoft windows$", r"microsoft windows publisher",
)]
HARDWARE_PUBLISHERS = [re.compile(p, re.I) for p in (
    r"intel", r"nvidia", r"advanced micro devices", r"\bamd\b", r"realtek",
    r"qualcomm", r"broadcom", r"mediatek", r"synaptics", r"elan micro", r"conexant",
    r"marvell", r"via technologies", r"logitech", r"samsung electronics",
)]
MICROSOFT_PUBLISHERS = [re.compile(r"microsoft", re.I)]

# ---------------------------------------------------------------------------
# 3. Файлы и папки — «мусор» и типы данных
# ---------------------------------------------------------------------------
SAFE_EXTENSIONS = {
    # дистрибутивы / архивы
    ".iso", ".img", ".zip", ".rar", ".7z", ".tar", ".gz", ".msi", ".exe.old", ".cab",
    # медиа
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".mp3", ".flac", ".wav",
    # прочее
    ".tmp", ".log", ".dmp", ".bak", ".old", ".torrent", ".part", ".crdownload",
}
CAUTION_EXTENSIONS = {
    ".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow2",   # диски виртуальных машин / WSL / Docker
    ".pst", ".ost",                               # почта Outlook
    ".db", ".sqlite", ".mdf", ".ldf",             # базы данных
    ".dll", ".sys", ".exe",                       # исполняемые
}

# Известные «мусорные» папки, содержимое которых безопасно чистить.
# (label, path, importance_hint)
def known_junk_folders() -> list[tuple[str, str, str]]:
    lad = LOCALAPPDATA
    res = [
        ("Временные файлы пользователя (%TEMP%)", TEMP, "safe"),
        ("Временные файлы Windows", os.path.join(WINDIR, "Temp"), "safe"),
        ("Кэш обновлений Windows (SoftwareDistribution\\Download)",
         os.path.join(WINDIR, "SoftwareDistribution", "Download"), "caution"),
        ("Отчёты об ошибках Windows (WER)", os.path.join(PROGRAM_DATA, "Microsoft", "Windows", "WER"), "safe"),
        ("Дампы памяти (LiveKernelReports)", os.path.join(WINDIR, "LiveKernelReports"), "safe"),
        ("Кэш эскизов Explorer", os.path.join(lad, "Microsoft", "Windows", "Explorer"), "safe"),
        ("INetCache", os.path.join(lad, "Microsoft", "Windows", "INetCache"), "safe"),
        ("Кэш Google Chrome", os.path.join(lad, "Google", "Chrome", "User Data", "Default", "Cache"), "safe"),
        ("Кэш Google Chrome (Code Cache)", os.path.join(lad, "Google", "Chrome", "User Data", "Default", "Code Cache"), "safe"),
        ("Кэш Microsoft Edge", os.path.join(lad, "Microsoft", "Edge", "User Data", "Default", "Cache"), "safe"),
        ("Кэш Microsoft Edge (Code Cache)", os.path.join(lad, "Microsoft", "Edge", "User Data", "Default", "Code Cache"), "safe"),
        ("Кэш Яндекс.Браузера", os.path.join(lad, "Yandex", "YandexBrowser", "User Data", "Default", "Cache"), "safe"),
        ("Кэш шейдеров DirectX", os.path.join(lad, "D3DSCache"), "safe"),
        ("Кэш шейдеров NVIDIA", os.path.join(lad, "NVIDIA", "DXCache"), "safe"),
        ("Кэш шейдеров NVIDIA (GL)", os.path.join(lad, "NVIDIA", "GLCache"), "safe"),
        ("Кэш шейдеров AMD", os.path.join(lad, "AMD", "DxCache"), "safe"),
        ("Кэш pip", os.path.join(lad, "pip", "Cache"), "safe"),
        ("Кэш npm", os.path.join(APPDATA, "npm-cache") if APPDATA else "", "safe"),
        ("Кэш npm (Local)", os.path.join(lad, "npm-cache"), "safe"),
        ("Кэш Discord", os.path.join(APPDATA, "discord", "Cache") if APPDATA else "", "safe"),
        ("Логи CrashDumps", os.path.join(lad, "CrashDumps"), "safe"),
        ("Папка «Загрузки»", os.path.join(USERPROFILE, "Downloads"), "caution"),
    ]
    return [(l, p, h) for (l, p, h) in res if p and os.path.isdir(p)]


# Части пути, указывающие на кэш / временные данные (Зелёный)
SAFE_PATH_MARKERS = (
    "\\temp\\", "\\tmp\\", "\\cache\\", "\\caches\\", "\\code cache\\", "\\gpucache\\",
    "\\inetcache\\", "\\crashdumps\\", "\\downloads\\", "\\$recycle.bin\\",
    "\\softwaredistribution\\download\\",
)
# Части пути, указывающие на установленное ПО / данные приложений (Жёлтый)
CAUTION_PATH_MARKERS = (
    "\\program files\\", "\\program files (x86)\\", "\\programdata\\",
    "\\appdata\\roaming\\", "\\appdata\\local\\programs\\", "\\packages\\",
    "\\docker\\", "\\wsl\\",
)

# Общие имена издателей — их папки НИКОГДА не предлагаем удалять целиком как «хвост»
GENERIC_VENDOR_DIRS = {
    "microsoft", "windows", "intel", "nvidia", "nvidia corporation", "amd", "google",
    "common files", "packages", "programs", "temp", "cache", "apple", "adobe",
    "mozilla", "realtek", "oracle", "jetbrains", "python", "steam",
}


def is_under(path: str, root: str) -> bool:
    """True, если path лежит внутри root (или равен ему)."""
    p, r = _norm(path), _norm(root)
    if not p or not r:
        return False
    return p == r or p.startswith(r.rstrip("\\") + "\\")


def is_critical_path(path: str) -> bool:
    return any(is_under(path, root) for root in CRITICAL_PATHS)


def is_protected_root(path: str) -> bool:
    return _norm(path) in PROTECTED_ROOTS

"""
Модели данных приложения.

ScanItem — единая сущность для всего, что показывается в таблице:
установленная программа (Win32 / UWP), крупный файл или «мусорная» папка.
"""
from __future__ import annotations

import enum
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional


class Importance(enum.IntEnum):
    """Уровень важности для ОС. Числовое значение используется для сортировки."""
    CRITICAL = 3   # Красный — удаление заблокировано
    CAUTION = 2    # Жёлтый — удалять с осторожностью
    SAFE = 1       # Зелёный — можно удалять
    UNKNOWN = 0    # Серый — не удалось определить

    @property
    def label(self) -> str:
        return {
            Importance.CRITICAL: "Критично",
            Importance.CAUTION: "Осторожно",
            Importance.SAFE: "Безопасно",
            Importance.UNKNOWN: "Неизвестно",
        }[self]

    @property
    def color(self) -> str:
        return {
            Importance.CRITICAL: "#e5484d",
            Importance.CAUTION: "#f5a524",
            Importance.SAFE: "#30a46c",
            Importance.UNKNOWN: "#8b8d98",
        }[self]


class ItemKind(enum.Enum):
    APP = "Программа"
    UWP = "UWP / Store"
    FILE = "Файл"
    FOLDER = "Папка"
    JUNK = "Кэш / Temp"

    @property
    def label(self) -> str:
        return self.value


@dataclass
class ScanItem:
    kind: ItemKind
    name: str
    path: str = ""                      # InstallLocation или путь к файлу/папке
    size: int = 0                       # байты (включая связанные папки)
    last_used: Optional[datetime] = None
    last_used_source: str = ""          # Prefetch / UserAssist / atime / ...
    importance: Importance = Importance.UNKNOWN
    reason: str = ""                    # почему присвоен такой статус
    publisher: str = ""
    version: str = ""
    signer: str = ""                    # издатель из цифровой подписи
    # --- специфично для программ ---
    uninstall_string: str = ""
    registry_hive: str = ""             # "HKLM" / "HKCU"
    registry_key: str = ""              # путь ключа Uninstall\...
    registry_view: int = 0              # KEY_WOW64_64KEY / KEY_WOW64_32KEY / 0
    main_exe: str = ""
    related_paths: list[str] = field(default_factory=list)  # AppData/ProgramData и т.п.
    package_full_name: str = ""         # для UWP

    @property
    def size_mb(self) -> float:
        return self.size / (1024 * 1024)

    @property
    def deletable(self) -> bool:
        return self.importance != Importance.CRITICAL


def human_size(num: int) -> str:
    """Байты -> строка вида '1.25 ГБ'."""
    value = float(num)
    for unit in ("Б", "КБ", "МБ", "ГБ", "ТБ"):
        if value < 1024 or unit == "ТБ":
            return f"{value:.0f} {unit}" if unit == "Б" else f"{value:.2f} {unit}"
        value /= 1024
    return f"{value:.2f} ТБ"

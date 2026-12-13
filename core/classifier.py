"""
Классификатор важности (светофор).

Решение принимается последовательно — от самых строгих правил к мягким:
  1. Путь внутри системных каталогов              -> CRITICAL
  2. Шаблон имени из базы знаний (VC++, .NET, драйверы, DirectX) -> CRITICAL
  3. SystemComponent=1 в реестре / UWP SignatureKind=System      -> CRITICAL
  4. Подпись/издатель Microsoft Windows                           -> CRITICAL
  5. Издатель-производитель железа (Intel, NVIDIA, Realtek...)    -> CAUTION
  6. Шаблоны «осторожно» (рантаймы, антивирусы, VPN, утилиты)    -> CAUTION
  7. Издатель Microsoft (прочее ПО)                               -> CAUTION
  8. Всё остальное стороннее                                      -> SAFE
Для файлов используется расширение и расположение.
"""
from __future__ import annotations

import os

from . import knowledge_base as kb
from .models import Importance, ScanItem


def _match_any(patterns, text: str) -> bool:
    return bool(text) and any(p.search(text) for p in patterns)


def classify_app(item: ScanItem, system_component: bool = False) -> None:
    name, pub, signer = item.name, item.publisher, item.signer

    if item.path and kb.is_critical_path(item.path):
        item.importance, item.reason = Importance.CRITICAL, "Расположена в защищённом системном каталоге"
        return
    if _match_any(kb.CRITICAL_APP_PATTERNS, name):
        item.importance, item.reason = Importance.CRITICAL, "Системный компонент / драйвер / рантайм (база знаний)"
        return
    if system_component:
        # SystemComponent=1 скрывает запись из «Программы и компоненты».
        # Для Microsoft / записей без деинсталлятора — это почти всегда часть системы,
        # сторонние же программы иногда тоже ставят этот флаг.
        if _match_any(kb.MICROSOFT_PUBLISHERS, pub) or not item.uninstall_string:
            item.importance, item.reason = Importance.CRITICAL, "Скрытый системный компонент (SystemComponent)"
        else:
            item.importance, item.reason = Importance.CAUTION, "Скрытый компонент другой программы (SystemComponent)"
        return
    if _match_any(kb.CRITICAL_PUBLISHERS, signer) or _match_any(kb.CRITICAL_PUBLISHERS, pub):
        item.importance, item.reason = Importance.CRITICAL, "Подписана как компонент Microsoft Windows"
        return
    if _match_any(kb.HARDWARE_PUBLISHERS, signer) or _match_any(kb.HARDWARE_PUBLISHERS, pub):
        item.importance, item.reason = Importance.CAUTION, f"ПО производителя оборудования ({signer or pub})"
        return
    if _match_any(kb.CAUTION_APP_PATTERNS, name):
        item.importance, item.reason = Importance.CAUTION, "Системная утилита / рантайм / фоновая служба"
        return
    if _match_any(kb.MICROSOFT_PUBLISHERS, signer) or _match_any(kb.MICROSOFT_PUBLISHERS, pub):
        item.importance, item.reason = Importance.CAUTION, "Программа Microsoft"
        return
    item.importance = Importance.SAFE
    item.reason = "Стороннее приложение" + (f" (подпись: {signer})" if signer else "")


def classify_uwp(item: ScanItem, signature_kind: str, is_framework: bool,
                 non_removable: bool) -> None:
    if non_removable or signature_kind.lower() == "system":
        item.importance, item.reason = Importance.CRITICAL, "Системный UWP-пакет Windows"
    elif is_framework:
        item.importance, item.reason = Importance.CRITICAL, "Фреймворк (зависимость других приложений)"
    elif _match_any(kb.CRITICAL_APP_PATTERNS, item.name):
        item.importance, item.reason = Importance.CRITICAL, "Системный компонент (база знаний)"
    elif "microsoft" in item.publisher.lower() or item.name.lower().startswith("microsoft."):
        item.importance, item.reason = Importance.CAUTION, "Встроенное приложение Microsoft Store"
    else:
        item.importance, item.reason = Importance.SAFE, "Стороннее приложение Store"


def classify_file(item: ScanItem) -> None:
    path = item.path
    name = os.path.basename(os.path.normcase(path))
    ext = os.path.splitext(name)[1] if item.kind.name == "FILE" else ""
    # завершающий "\" нужен, чтобы маркеры вида "\cache\" срабатывали и для папок
    lower = os.path.normcase(path).rstrip("\\") + "\\"

    if name in kb.CRITICAL_FILE_NAMES:
        item.importance, item.reason = Importance.CRITICAL, "Системный файл (подкачка/гибернация/загрузчик)"
        return
    if kb.is_critical_path(path):
        # Исключение: известный кэш внутри Windows (например, SoftwareDistribution\Download)
        if any(m in lower for m in ("\\softwaredistribution\\download\\", "\\windows\\temp\\")):
            item.importance, item.reason = Importance.CAUTION, "Кэш Windows (лучше чистить через «Очистку диска»)"
        else:
            item.importance, item.reason = Importance.CRITICAL, "Файл в системном каталоге Windows"
        return
    if ext in kb.CAUTION_EXTENSIONS:
        item.importance, item.reason = Importance.CAUTION, f"Тип {ext}: виртуальный диск / база / исполняемый файл"
        return
    if any(m in lower for m in kb.SAFE_PATH_MARKERS):
        item.importance, item.reason = Importance.SAFE, "Кэш / временные файлы / загрузки"
        return
    if any(m in lower for m in kb.CAUTION_PATH_MARKERS):
        item.importance, item.reason = Importance.CAUTION, "Принадлежит установленной программе"
        return
    if ext in kb.SAFE_EXTENSIONS:
        item.importance, item.reason = Importance.SAFE, f"Пользовательский файл ({ext}): медиа / архив / дистрибутив"
        return
    item.importance, item.reason = Importance.SAFE, "Пользовательский файл"

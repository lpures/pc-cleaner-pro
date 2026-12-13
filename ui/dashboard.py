"""Дашборд: карточки с общей статистикой."""
from __future__ import annotations

from datetime import datetime, timedelta

from PySide6.QtWidgets import QFrame, QHBoxLayout, QLabel, QProgressBar, QVBoxLayout, QWidget

from core import knowledge_base as kb
from core.file_scanner import disk_usage
from core.models import Importance, ItemKind, ScanItem, human_size


class StatCard(QFrame):
    def __init__(self, title: str, accent: str | None = None):
        super().__init__()
        self.setObjectName("card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(4)
        self.title = QLabel(title)
        self.title.setObjectName("cardTitle")
        self.value = QLabel("—")
        self.value.setObjectName("cardValue")
        if accent:
            self.value.setStyleSheet(f"color: {accent};")
        self.sub = QLabel("")
        self.sub.setObjectName("cardSub")
        self.bar = QProgressBar()
        self.bar.setFixedHeight(6)
        self.bar.setVisible(False)
        for w in (self.title, self.value, self.bar, self.sub):
            lay.addWidget(w)

    def set(self, value: str, sub: str = "", percent: int | None = None):
        self.value.setText(value)
        self.sub.setText(sub)
        if percent is not None:
            self.bar.setVisible(True)
            self.bar.setValue(percent)


def _dedup_by_path(items: list[ScanItem]) -> list[ScanItem]:
    """Убирает элементы, вложенные в другие (файл внутри уже учтённой папки)."""
    res: list[ScanItem] = []
    for it in sorted(items, key=lambda i: len(i.path)):
        if not any(kb.is_under(it.path, r.path) for r in res):
            res.append(it)
    return res


class Dashboard(QWidget):
    def __init__(self):
        super().__init__()
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(12)
        self.disk = StatCard("Диски (занято / всего)")
        self.found = StatCard("Найдено элементов")
        self.safe = StatCard("Можно безопасно освободить", Importance.SAFE.color)
        self.unused = StatCard("Не использовались > 6 месяцев", Importance.CAUTION.color)
        for c in (self.disk, self.found, self.safe, self.unused):
            lay.addWidget(c, 1)

    def update_disks(self, drives: list[str]):
        total, used, free = disk_usage(drives)
        pct = int(used * 100 / total) if total else 0
        self.disk.set(f"{human_size(used)} / {human_size(total)}",
                      f"Свободно: {human_size(free)}  •  {', '.join(d[:2] for d in drives)}", pct)

    def update_items(self, items: list[ScanItem]):
        apps = [i for i in items if i.kind in (ItemKind.APP, ItemKind.UWP)]
        files = [i for i in items if i.kind not in (ItemKind.APP, ItemKind.UWP)]
        self.found.set(str(len(items)), f"Программ: {len(apps)}  •  Файлов/папок: {len(files)}")

        safe_files = _dedup_by_path([i for i in files if i.importance == Importance.SAFE and i.path])
        safe_apps = [i for i in apps if i.importance == Importance.SAFE]
        sf, sa = sum(i.size for i in safe_files), sum(i.size for i in safe_apps)
        self.safe.set(human_size(sf + sa),
                      f"Файлы и кэш: {human_size(sf)}  •  Программы: {human_size(sa)}")

        border = datetime.now() - timedelta(days=180)
        old = [i for i in items if i.importance != Importance.CRITICAL
               and i.last_used and i.last_used < border]
        old_sz = sum(i.size for i in _dedup_by_path([i for i in old if i.path]))
        self.unused.set(str(len(old)), f"Объём: {human_size(old_sz)}")

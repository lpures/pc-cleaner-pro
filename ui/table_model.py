"""
Модель таблицы (Model/View Qt) + прокси для фильтрации и сортировки.

QAbstractTableModel не копирует данные в виджеты, поэтому таблица спокойно
держит десятки тысяч строк без подтормаживаний.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QSortFilterProxyModel, Qt
from PySide6.QtGui import QBrush, QColor, QFont

from core.models import Importance, ItemKind, ScanItem, human_size

SORT_ROLE = Qt.UserRole + 1
ITEM_ROLE = Qt.UserRole + 2

COLUMNS = ["Статус", "Название", "Тип", "Размер", "Последнее использование",
           "Издатель / подпись", "Расположение", "Обоснование"]
COL_STATUS, COL_NAME, COL_KIND, COL_SIZE, COL_LAST, COL_PUB, COL_PATH, COL_REASON = range(8)


class ItemsModel(QAbstractTableModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.items: list[ScanItem] = []

    # --- API ---
    def set_items(self, items: list[ScanItem]) -> None:
        self.beginResetModel()
        self.items = list(items)
        self.endResetModel()

    def append_items(self, items: list[ScanItem]) -> None:
        if not items:
            return
        start = len(self.items)
        self.beginInsertRows(QModelIndex(), start, start + len(items) - 1)
        self.items.extend(items)
        self.endInsertRows()

    def remove_item(self, item: ScanItem) -> None:
        for row, it in enumerate(self.items):
            if it is item:
                self.beginRemoveRows(QModelIndex(), row, row)
                del self.items[row]
                self.endRemoveRows()
                return

    def update_item(self, item: ScanItem) -> None:
        for row, it in enumerate(self.items):
            if it is item:
                self.dataChanged.emit(self.index(row, 0), self.index(row, len(COLUMNS) - 1))
                return

    def clear_kinds(self, kinds: set[ItemKind]) -> None:
        self.set_items([i for i in self.items if i.kind not in kinds])

    # --- Qt overrides ---
    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.items)

    def columnCount(self, parent=QModelIndex()):
        return len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        if not index.isValid():
            return None
        it = self.items[index.row()]
        col = index.column()

        if role == ITEM_ROLE:
            return it
        if role == Qt.DisplayRole:
            if col == COL_STATUS:
                return "●  " + it.importance.label
            if col == COL_NAME:
                return it.name + (f"  {it.version}" if it.version else "")
            if col == COL_KIND:
                return it.kind.label
            if col == COL_SIZE:
                return human_size(it.size)
            if col == COL_LAST:
                if not it.last_used:
                    return "—"
                return f"{it.last_used:%d.%m.%Y}  ({it.last_used_source})"
            if col == COL_PUB:
                return it.signer or it.publisher
            if col == COL_PATH:
                return it.path
            if col == COL_REASON:
                return it.reason
        if role == SORT_ROLE:
            if col == COL_STATUS:
                return int(it.importance)
            if col == COL_SIZE:
                return it.size
            if col == COL_LAST:
                return it.last_used.timestamp() if it.last_used else 0.0
            return (self.data(index, Qt.DisplayRole) or "").lower()
        if role == Qt.ForegroundRole and col == COL_STATUS:
            return QBrush(QColor(it.importance.color))
        if role == Qt.FontRole and col in (COL_STATUS, COL_SIZE):
            f = QFont()
            f.setBold(True)
            return f
        if role == Qt.TextAlignmentRole and col == COL_SIZE:
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role == Qt.ToolTipRole:
            tip = [f"<b>{it.name}</b>", f"Статус: {it.importance.label} — {it.reason}"]
            if it.path:
                tip.append(f"Путь: {it.path}")
            if it.main_exe:
                tip.append(f"Главный exe: {it.main_exe}")
            if it.related_paths:
                tip.append("Связанные папки:<br>" + "<br>".join(it.related_paths))
            return "<br>".join(tip)
        return None


class ItemsFilterProxy(QSortFilterProxyModel):
    """Фильтры: поиск, тип, статус, «не использовалось N дней»."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setSortRole(SORT_ROLE)
        self.search = ""
        self.kinds: set[ItemKind] | None = None
        self.importance: Importance | None = None
        self.unused_days = 0

    def set_filters(self, search=None, kinds=..., importance=..., unused_days=None):
        if search is not None:
            self.search = search.lower().strip()
        if kinds is not ...:
            self.kinds = kinds
        if importance is not ...:
            self.importance = importance
        if unused_days is not None:
            self.unused_days = unused_days
        self.invalidateFilter()

    def filterAcceptsRow(self, row, parent):
        it: ScanItem = self.sourceModel().items[row]
        if self.kinds is not None and it.kind not in self.kinds:
            return False
        if self.importance is not None and it.importance != self.importance:
            return False
        if self.unused_days:
            # Элементы без даты считаем «давно не использовавшимися»
            if it.last_used and it.last_used > datetime.now() - timedelta(days=self.unused_days):
                return False
        if self.search:
            hay = f"{it.name} {it.publisher} {it.signer} {it.path}".lower()
            if self.search not in hay:
                return False
        return True

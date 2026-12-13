"""Диалоги подтверждения удаления и выбора «хвостов»."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QDialog, QHBoxLayout, QLabel, QListWidget,
                               QListWidgetItem, QPushButton, QVBoxLayout)

from core.models import Importance, ItemKind, ScanItem, human_size


def _consequences(item: ScanItem) -> str:
    if item.kind in (ItemKind.APP, ItemKind.UWP):
        base = ("Будет запущен штатный деинсталлятор программы. Её настройки, сохранения и "
                "лицензии могут быть потеряны. Программы, которые от неё зависят, перестанут работать.")
    elif item.kind == ItemKind.JUNK:
        base = "Содержимое папки будет удалено безвозвратно (файлы, занятые другими программами, будут пропущены)."
    elif item.kind == ItemKind.FOLDER:
        base = "Папка со всем содержимым будет перемещена в Корзину (или удалена навсегда)."
    else:
        base = "Файл будет перемещён в Корзину (или удалён навсегда)."
    if item.importance == Importance.CAUTION:
        base += ("\n\n⚠ Элемент помечен как «Осторожно»: " + item.reason +
                 ". Удаление может нарушить работу оборудования, служб или других программ.")
    return base


class ConfirmDeleteDialog(QDialog):
    """Обязательное окно подтверждения с описанием последствий."""

    def __init__(self, items: list[ScanItem], parent=None):
        super().__init__(parent)
        self.setWindowTitle("Подтверждение удаления")
        self.setMinimumWidth(560)
        self.items = items
        lay = QVBoxLayout(self)
        lay.setSpacing(12)

        total = sum(i.size for i in items)
        title = QLabel(f"Удалить {len(items)} элемент(ов) — {human_size(total)}?")
        title.setObjectName("h1")
        lay.addWidget(title)

        lst = QListWidget()
        lst.setMaximumHeight(160)
        for it in items:
            li = QListWidgetItem(f"●  {it.name}   —   {human_size(it.size)}   [{it.importance.label}]")
            li.setForeground(Qt.GlobalColor.white)
            li.setToolTip(it.path)
            lst.addItem(li)
        lay.addWidget(lst)

        text = _consequences(items[0]) if len(items) == 1 else (
            "Файлы и папки будут перемещены в Корзину; папки кэша — очищены. "
            "Проверьте список перед продолжением.")
        info = QLabel(text)
        info.setWordWrap(True)
        info.setObjectName("dim")
        lay.addWidget(info)

        has_files = any(i.kind in (ItemKind.FILE, ItemKind.FOLDER) for i in items)
        self.permanent = QCheckBox("Удалить навсегда, минуя Корзину")
        self.permanent.setVisible(has_files)
        lay.addWidget(self.permanent)

        # Для «жёлтых» элементов требуется явное подтверждение пользователя
        self.ack = QCheckBox("Я понимаю последствия и хочу продолжить")
        needs_ack = any(i.importance in (Importance.CAUTION, Importance.UNKNOWN) for i in items)
        self.ack.setVisible(needs_ack)
        lay.addWidget(self.ack)

        btns = QHBoxLayout()
        btns.addStretch()
        cancel = QPushButton("Отмена")
        cancel.clicked.connect(self.reject)
        self.ok = QPushButton("Удалить")
        self.ok.setObjectName("danger")
        self.ok.clicked.connect(self.accept)
        self.ok.setEnabled(not needs_ack)
        self.ack.toggled.connect(self.ok.setEnabled)
        btns.addWidget(cancel)
        btns.addWidget(self.ok)
        lay.addLayout(btns)
        cancel.setFocus()  # по умолчанию фокус на «Отмена», а не на опасной кнопке

    @property
    def is_permanent(self) -> bool:
        return self.permanent.isChecked()


class LeftoversDialog(QDialog):
    """Список найденных «хвостов» с чекбоксами."""

    def __init__(self, app_name: str, leftovers: list, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Оставшиеся файлы и записи реестра")
        self.setMinimumSize(720, 420)
        self.leftovers = leftovers
        lay = QVBoxLayout(self)

        title = QLabel(f"После удаления «{app_name}» найдено остатков: {len(leftovers)}")
        title.setObjectName("h1")
        lay.addWidget(title)
        hint = QLabel("Папки будут перемещены в Корзину, для веток реестра создаётся резервная "
                      "копия .reg в папке backups. Снимите отметки с того, что хотите сохранить "
                      "(например, сохранения игр).")
        hint.setWordWrap(True)
        hint.setObjectName("dim")
        lay.addWidget(hint)

        self.list = QListWidget()
        for lo in leftovers:
            icon = "📁" if lo.kind == "folder" else "🔑"
            size = f" — {human_size(lo.size)}" if lo.kind == "folder" else ""
            li = QListWidgetItem(f"{icon}  {lo.path}{size}    ({lo.note})")
            li.setFlags(li.flags() | Qt.ItemIsUserCheckable)
            li.setCheckState(Qt.Checked)
            self.list.addItem(li)
        lay.addWidget(self.list)

        btns = QHBoxLayout()
        btns.addStretch()
        skip = QPushButton("Оставить всё")
        skip.clicked.connect(self.reject)
        ok = QPushButton("Удалить отмеченное")
        ok.setObjectName("danger")
        ok.clicked.connect(self.accept)
        btns.addWidget(skip)
        btns.addWidget(ok)
        lay.addLayout(btns)

    def selected(self) -> list:
        return [lo for i, lo in enumerate(self.leftovers)
                if self.list.item(i).checkState() == Qt.Checked]

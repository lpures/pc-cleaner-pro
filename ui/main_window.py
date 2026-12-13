"""Главное окно приложения."""
from __future__ import annotations

import os
import subprocess

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QAction, QGuiApplication, QKeySequence
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QFrame, QHBoxLayout,
                               QHeaderView, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox,
                               QProgressBar, QPushButton, QSpinBox, QTableView, QVBoxLayout,
                               QWidget)

from core.admin import is_admin, relaunch_as_admin
from core.file_scanner import list_drives
from core.models import Importance, ItemKind, ScanItem
from core.size_calc import folder_size
from core.uninstaller import _reg_exists
from ui.dashboard import Dashboard
from ui.dialogs import ConfirmDeleteDialog, LeftoversDialog
from ui.table_model import (COL_LAST, COL_NAME, COL_PATH, COL_PUB, COL_REASON, COL_SIZE,
                            COL_STATUS, ITEM_ROLE, ItemsFilterProxy, ItemsModel)
from ui.workers import (AppScanWorker, DeleteWorker, FileScanWorker, LeftoverScanWorker,
                        UninstallWorker)

APP_KINDS = {ItemKind.APP, ItemKind.UWP}
FILE_KINDS = {ItemKind.FILE, ItemKind.FOLDER, ItemKind.JUNK}


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PC Cleaner Pro — анализ и безопасная очистка")
        self.resize(1400, 860)
        self._workers: set = set()      # держим ссылки на потоки, чтобы их не собрал GC
        self.scan_worker = None
        self.drives = list_drives()

        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        lay = QVBoxLayout(root)
        lay.setContentsMargins(20, 16, 20, 12)
        lay.setSpacing(12)

        lay.addLayout(self._build_header())
        if not is_admin():
            lay.addWidget(self._build_admin_banner())
        self.dashboard = Dashboard()
        lay.addWidget(self.dashboard)
        lay.addLayout(self._build_scan_controls())
        lay.addLayout(self._build_filters())
        lay.addWidget(self._build_table(), 1)
        lay.addLayout(self._build_footer())

        self.dashboard.update_disks(self.selected_drives())
        self.dashboard.update_items([])

    # ------------------------------------------------------------------ UI
    def _build_header(self):
        h = QHBoxLayout()
        title = QLabel("PC Cleaner Pro")
        title.setObjectName("h1")
        sub = QLabel("Глубокий анализ программ и файлов • статусы важности • безопасное удаление")
        sub.setObjectName("dim")
        h.addWidget(title)
        h.addSpacing(12)
        h.addWidget(sub)
        h.addStretch()
        role = QLabel("🛡 Администратор" if is_admin() else "👤 Обычный пользователь")
        role.setObjectName("dim")
        h.addWidget(role)
        return h

    def _build_admin_banner(self):
        f = QFrame()
        f.setObjectName("banner")
        h = QHBoxLayout(f)
        h.setContentsMargins(12, 8, 12, 8)
        lbl = QLabel("⚠ Приложение запущено без прав администратора: недоступны Prefetch, часть "
                     "системных папок и удаление программ, установленных для всех пользователей.")
        lbl.setWordWrap(True)
        btn = QPushButton("Перезапустить от администратора")
        btn.clicked.connect(self._relaunch_admin)
        h.addWidget(lbl, 1)
        h.addWidget(btn)
        return f

    def _build_scan_controls(self):
        h = QHBoxLayout()
        self.btn_apps = QPushButton("🔍  Сканировать программы")
        self.btn_apps.setObjectName("primary")
        self.btn_apps.clicked.connect(self.scan_apps)
        self.btn_files = QPushButton("💾  Найти крупные файлы и кэш")
        self.btn_files.setObjectName("primary")
        self.btn_files.clicked.connect(self.scan_files)
        self.btn_stop = QPushButton("■  Стоп")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_scan)
        for b in (self.btn_apps, self.btn_files, self.btn_stop):
            h.addWidget(b)
        h.addSpacing(16)

        h.addWidget(QLabel("Диски:"))
        self.drive_checks: list[QCheckBox] = []
        for d in self.drives:
            cb = QCheckBox(d[:2])
            cb.setChecked(d.upper().startswith(os.environ.get("SystemDrive", "C:").upper()))
            cb.toggled.connect(lambda _: self.dashboard.update_disks(self.selected_drives()))
            self.drive_checks.append(cb)
            h.addWidget(cb)
        h.addSpacing(16)

        h.addWidget(QLabel("Файлы от"))
        self.min_file = QSpinBox()
        self.min_file.setRange(10, 100000)
        self.min_file.setValue(100)
        self.min_file.setSuffix(" МБ")
        h.addWidget(self.min_file)
        h.addWidget(QLabel("Папки от"))
        self.min_folder = QSpinBox()
        self.min_folder.setRange(100, 1000000)
        self.min_folder.setValue(1024)
        self.min_folder.setSingleStep(256)
        self.min_folder.setSuffix(" МБ")
        h.addWidget(self.min_folder)
        self.skip_windows = QCheckBox("Пропускать папку Windows")
        self.skip_windows.setChecked(True)
        h.addWidget(self.skip_windows)
        self.include_uwp = QCheckBox("UWP / Store")
        self.include_uwp.setChecked(True)
        h.addWidget(self.include_uwp)
        h.addStretch()
        return h

    def _build_filters(self):
        h = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Поиск по названию, издателю или пути…  (Ctrl+F)")
        self.search.setClearButtonEnabled(True)
        # Небольшая задержка, чтобы не фильтровать на каждое нажатие клавиши
        self._search_timer = QTimer(self, singleShot=True, interval=200)
        self._search_timer.timeout.connect(lambda: self.proxy.set_filters(search=self.search.text()))
        self.search.textChanged.connect(lambda _: self._search_timer.start())
        find_action = QAction(self)
        find_action.setShortcut(QKeySequence.Find)
        find_action.triggered.connect(self.search.setFocus)
        self.addAction(find_action)
        h.addWidget(self.search, 1)

        self.kind_filter = QComboBox()
        self.kind_filter.addItem("Все типы", None)
        self.kind_filter.addItem("Только программы", APP_KINDS)
        self.kind_filter.addItem("Только файлы и папки", {ItemKind.FILE, ItemKind.FOLDER})
        self.kind_filter.addItem("Только кэш / Temp", {ItemKind.JUNK})
        self.kind_filter.currentIndexChanged.connect(
            lambda _: self.proxy.set_filters(kinds=self.kind_filter.currentData()))
        h.addWidget(self.kind_filter)

        self.imp_filter = QComboBox()
        self.imp_filter.addItem("Любой статус", None)
        for imp in (Importance.SAFE, Importance.CAUTION, Importance.CRITICAL):
            self.imp_filter.addItem("● " + imp.label, imp)
        self.imp_filter.currentIndexChanged.connect(
            lambda _: self.proxy.set_filters(importance=self.imp_filter.currentData()))
        h.addWidget(self.imp_filter)

        self.unused_filter = QComboBox()
        for label, days in (("Любая активность", 0), ("Не использовалось > 1 месяца", 30),
                            ("Не использовалось > 6 месяцев", 182), ("Не использовалось > 1 года", 365)):
            self.unused_filter.addItem(label, days)
        self.unused_filter.currentIndexChanged.connect(
            lambda _: self.proxy.set_filters(unused_days=self.unused_filter.currentData()))
        h.addWidget(self.unused_filter)
        return h

    def _build_table(self):
        self.model = ItemsModel(self)
        self.proxy = ItemsFilterProxy(self)
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(COL_SIZE, Qt.DescendingOrder)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._context_menu)
        self.table.doubleClicked.connect(lambda _: self.open_location())
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(QHeaderView.Interactive)
        hdr.setStretchLastSection(True)
        for col, w in ((COL_STATUS, 120), (COL_NAME, 300), (2, 110), (COL_SIZE, 100),
                       (COL_LAST, 220), (COL_PUB, 200), (COL_PATH, 300), (COL_REASON, 300)):
            self.table.setColumnWidth(col, w)
        self.table.selectionModel().selectionChanged.connect(self._update_buttons)
        return self.table

    def _build_footer(self):
        h = QHBoxLayout()
        v = QVBoxLayout()
        self.status = QLabel("Готово к сканированию")
        self.status.setObjectName("dim")
        self.progress = QProgressBar()
        self.progress.setFixedHeight(8)
        self.progress.setValue(0)
        v.addWidget(self.status)
        v.addWidget(self.progress)
        h.addLayout(v, 1)
        self.btn_open = QPushButton("📂  Открыть расположение")
        self.btn_open.clicked.connect(self.open_location)
        self.btn_delete = QPushButton("🗑  Удалить выбранное")
        self.btn_delete.setObjectName("danger")
        self.btn_delete.clicked.connect(self.delete_selected)
        self.btn_open.setEnabled(False)
        self.btn_delete.setEnabled(False)
        h.addWidget(self.btn_open)
        h.addWidget(self.btn_delete)
        return h

    # ------------------------------------------------------------ helpers
    def selected_drives(self) -> list[str]:
        return [d for d, cb in zip(self.drives, self.drive_checks) if cb.isChecked()]

    def selected_items(self) -> list[ScanItem]:
        rows = self.table.selectionModel().selectedRows()
        return [self.proxy.data(r, ITEM_ROLE) for r in rows]

    def _update_buttons(self, *_):
        items = self.selected_items()
        self.btn_open.setEnabled(len(items) == 1 and bool(items[0].path))
        # Красные элементы удалить нельзя — кнопка неактивна
        self.btn_delete.setEnabled(bool(items) and all(i.deletable for i in items)
                                   and self.scan_worker is None)
        if items and not all(i.deletable for i in items):
            self.status.setText("🔒 Среди выбранного есть критичные элементы — удаление заблокировано")

    def _set_scanning(self, scanning: bool):
        self.btn_apps.setEnabled(not scanning)
        self.btn_files.setEnabled(not scanning)
        self.btn_stop.setEnabled(scanning)
        if not scanning:
            self.scan_worker = None
            self.progress.setRange(0, 100)
        self._update_buttons()

    def _on_progress(self, done: int, total: int, msg: str):
        if total <= 0:
            self.progress.setRange(0, 0)       # «бегущий» индикатор
        else:
            self.progress.setRange(0, total)
            self.progress.setValue(done)
        self.status.setText(msg if len(msg) < 140 else "…" + msg[-137:])

    def _refresh_stats(self):
        self.dashboard.update_items(self.model.items)
        self.dashboard.update_disks(self.selected_drives())

    def _start(self, worker):
        self._workers.add(worker)
        worker.finished.connect(lambda: self._workers.discard(worker))
        worker.start()

    # ------------------------------------------------------------ сканирование
    def scan_apps(self):
        self.model.clear_kinds(APP_KINDS)
        w = AppScanWorker(self.include_uwp.isChecked())
        w.progress.connect(self._on_progress)
        w.finished_items.connect(self._apps_done)
        self.scan_worker = w
        self._set_scanning(True)
        self._start(w)

    def _apps_done(self, items: list):
        self.model.append_items(items)
        self._set_scanning(False)
        self.progress.setValue(100)
        self.status.setText(f"Сканирование программ завершено: {len(items)} элементов")
        self._refresh_stats()

    def scan_files(self):
        drives = self.selected_drives()
        if not drives:
            QMessageBox.information(self, "Нет дисков", "Отметьте хотя бы один диск.")
            return
        self.model.clear_kinds(FILE_KINDS)
        w = FileScanWorker(drives, self.min_file.value(), self.min_folder.value(),
                           self.skip_windows.isChecked())
        w.progress.connect(self._on_progress)
        w.items_found.connect(self._files_batch)
        w.done.connect(self._files_done)
        self.scan_worker = w
        self._set_scanning(True)
        self._start(w)

    def _files_batch(self, items: list):
        self.model.append_items(items)
        self.dashboard.update_items(self.model.items)

    def _files_done(self):
        self._set_scanning(False)
        self.progress.setValue(100)
        n = sum(1 for i in self.model.items if i.kind in FILE_KINDS)
        self.status.setText(f"Сканирование файлов завершено: найдено {n} элементов")
        self._refresh_stats()

    def stop_scan(self):
        if self.scan_worker:
            self.scan_worker.cancel()
            self.status.setText("Остановка…")

    # ------------------------------------------------------------ действия
    def open_location(self):
        items = self.selected_items()
        if not items or not items[0].path:
            return
        p = items[0].path
        if os.path.isfile(p):
            subprocess.Popen(["explorer", "/select,", p])
        elif os.path.isdir(p):
            os.startfile(p)

    def _context_menu(self, pos):
        items = self.selected_items()
        if not items:
            return
        m = QMenu(self)
        m.addAction("📂 Открыть расположение", self.open_location)
        m.addAction("📋 Копировать путь",
                    lambda: QGuiApplication.clipboard().setText("\n".join(i.path for i in items)))
        if len(items) == 1 and items[0].kind in APP_KINDS:
            m.addAction("🧹 Найти «хвосты» (без деинсталляции)", lambda: self._scan_leftovers(items[0]))
        m.addSeparator()
        act = m.addAction("🗑 Удалить / деинсталлировать", self.delete_selected)
        act.setEnabled(all(i.deletable for i in items))
        m.exec(self.table.viewport().mapToGlobal(pos))

    def delete_selected(self):
        items = self.selected_items()
        if not items:
            return
        if any(not i.deletable for i in items):
            QMessageBox.warning(self, "Удаление заблокировано",
                                "Выбраны элементы со статусом «Критично». Их удаление может "
                                "сделать Windows неработоспособной и заблокировано.")
            return
        apps = [i for i in items if i.kind in APP_KINDS]
        if apps and len(items) > 1:
            QMessageBox.information(self, "По одной программе",
                                    "Программы удаляются по одной (деинсталлятор интерактивный). "
                                    "Выберите одну программу или только файлы.")
            return
        dlg = ConfirmDeleteDialog(items, self)
        if dlg.exec() != ConfirmDeleteDialog.Accepted:
            return
        if apps:
            self._uninstall(apps[0])
        else:
            w = DeleteWorker(items=items, permanent=dlg.is_permanent)
            w.result.connect(self._delete_done)
            self.status.setText("Удаление…")
            self._start(w)

    def _delete_done(self, results: list):
        ok_cnt, errors = 0, []
        for obj, ok, msg in results:
            if ok:
                ok_cnt += 1
                if isinstance(obj, ScanItem):
                    if obj.kind == ItemKind.JUNK:
                        obj.size = folder_size(obj.path)
                        if obj.size < 1024 * 1024:
                            self.model.remove_item(obj)
                        else:
                            self.model.update_item(obj)
                    else:
                        self.model.remove_item(obj)
            else:
                errors.append(f"• {getattr(obj, 'name', None) or obj.path}: {msg}")
        self._refresh_stats()
        self.status.setText(f"Готово: успешно {ok_cnt}, ошибок {len(errors)}")
        if errors:
            QMessageBox.warning(self, "Часть элементов не удалена", "\n".join(errors[:20]))
        else:
            details = "\n".join(f"• {msg}" for _, ok, msg in results if ok)[:2000]
            QMessageBox.information(self, "Удаление завершено", details or "Готово")

    # ------------------------------------------------------------ деинсталляция
    def _uninstall(self, item: ScanItem):
        w = UninstallWorker(item)
        w.status.connect(self.status.setText)
        w.uninstall_done.connect(lambda rc, msg: self._uninstall_done(item, rc, msg))
        self.progress.setRange(0, 0)
        self._start(w)

    def _uninstall_done(self, item: ScanItem, rc: int, msg: str):
        self.progress.setRange(0, 100)
        if rc == -1:
            QMessageBox.critical(self, "Ошибка деинсталляции", msg)
            return
        # Некоторые деинсталляторы (NSIS, Inno) перезапускают себя из %TEMP% и
        # процесс завершается раньше, чем удаление закончено — просим подтверждение.
        QMessageBox.information(
            self, "Деинсталлятор завершён",
            f"{msg}.\n\nЕсли окно деинсталлятора ещё открыто — завершите удаление в нём, "
            f"затем нажмите OK для поиска оставшихся файлов и записей реестра.")
        still_installed = (item.kind == ItemKind.APP and item.registry_key
                           and _reg_exists(item.registry_hive, item.registry_key, item.registry_view))
        if not still_installed:
            self.model.remove_item(item)
            self._refresh_stats()
        self._scan_leftovers(item)

    def _scan_leftovers(self, item: ScanItem):
        self.status.setText(f"Поиск «хвостов» для {item.name}…")
        w = LeftoverScanWorker(item)
        w.found.connect(lambda lst: self._show_leftovers(item, lst))
        self._start(w)

    def _show_leftovers(self, item: ScanItem, leftovers: list):
        if not leftovers:
            self.status.setText(f"«Хвостов» для {item.name} не найдено")
            QMessageBox.information(self, "Чисто", "Оставшихся файлов и записей реестра не найдено.")
            return
        dlg = LeftoversDialog(item.name, leftovers, self)
        if dlg.exec() == LeftoversDialog.Accepted and dlg.selected():
            w = DeleteWorker(leftovers=dlg.selected())
            w.result.connect(self._delete_done)
            self._start(w)

    # ------------------------------------------------------------ прочее
    def _relaunch_admin(self):
        if relaunch_as_admin():
            self.close()

    def closeEvent(self, e):
        for w in list(self._workers):
            if hasattr(w, "cancel"):
                w.cancel()
        for w in list(self._workers):
            w.wait(3000)
        super().closeEvent(e)

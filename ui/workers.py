"""
Фоновые потоки (QThread). UI-поток никогда не выполняет долгих операций:
сканирование, деинсталляция и удаление работают здесь, а результаты
передаются в интерфейс через сигналы (потокобезопасно, через очередь событий Qt).
"""
from __future__ import annotations

import threading

from PySide6.QtCore import QThread, Signal

from core.app_scanner import scan_applications
from core.file_scanner import FileScanner
from core.uninstaller import delete_item_files, delete_leftovers, find_leftovers, run_uninstaller


class AppScanWorker(QThread):
    progress = Signal(int, int, str)       # done, total, message
    finished_items = Signal(list)

    def __init__(self, include_uwp: bool = True, parent=None):
        super().__init__(parent)
        self.include_uwp = include_uwp
        self.cancel_event = threading.Event()

    def run(self):
        items = scan_applications(progress=self.progress.emit, cancel=self.cancel_event,
                                  include_uwp=self.include_uwp)
        self.finished_items.emit(items)

    def cancel(self):
        self.cancel_event.set()


class FileScanWorker(QThread):
    progress = Signal(int, int, str)
    items_found = Signal(list)             # порции найденных элементов
    done = Signal()

    def __init__(self, drives, min_file_mb, min_folder_mb, skip_windows, parent=None):
        super().__init__(parent)
        self.cancel_event = threading.Event()
        self.args = (drives, min_file_mb, min_folder_mb, skip_windows)

    def run(self):
        drives, min_file_mb, min_folder_mb, skip_windows = self.args
        # Прогресс в байтах может превышать int32 — передаём в мегабайтах
        FileScanner(
            drives, min_file_mb, min_folder_mb, skip_windows,
            progress=lambda d, t, m: self.progress.emit(d >> 20, t >> 20, m),
            on_items=lambda items: self.items_found.emit(list(items)),
            cancel=self.cancel_event,
        ).run()
        self.done.emit()

    def cancel(self):
        self.cancel_event.set()


class UninstallWorker(QThread):
    """Запускает штатный деинсталлятор и ждёт его завершения."""
    status = Signal(str)
    uninstall_done = Signal(int, str)   # код, сообщение

    def __init__(self, item, parent=None):
        super().__init__(parent)
        self.item = item

    def run(self):
        self.status.emit(f"Запущен деинсталлятор: {self.item.name}. Дождитесь его завершения…")
        rc, msg = run_uninstaller(self.item)
        self.uninstall_done.emit(rc, msg)


class LeftoverScanWorker(QThread):
    found = Signal(list)

    def __init__(self, item, parent=None):
        super().__init__(parent)
        self.item = item

    def run(self):
        self.found.emit(find_leftovers(self.item))


class DeleteWorker(QThread):
    """Удаление файлов/папок или хвостов."""
    result = Signal(list)   # [(объект, ok, сообщение)]

    def __init__(self, items=None, leftovers=None, permanent=False, parent=None):
        super().__init__(parent)
        self.items = items or []
        self.leftovers = leftovers or []
        self.permanent = permanent

    def run(self):
        out = []
        for it in self.items:
            ok, msg = delete_item_files(it, self.permanent)
            out.append((it, ok, msg))
        if self.leftovers:
            out.extend(delete_leftovers(self.leftovers))
        self.result.emit(out)

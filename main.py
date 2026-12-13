"""
PC Cleaner Pro — точка входа.

Запуск:
    pip install -r requirements.txt
    python main.py            # обычный режим
    python main.py --admin    # сразу запросить права администратора (UAC)
"""
import ctypes
import os
import sys

# Позволяет запускать main.py из любой текущей папки
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PySide6.QtGui import QIcon  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from core.admin import is_admin, relaunch_as_admin  # noqa: E402
from ui.main_window import MainWindow  # noqa: E402
from ui.theme import apply_dark_theme  # noqa: E402


def main() -> int:
    if sys.platform != "win32":
        print("Приложение работает только в Windows.")
        return 1
    if "--admin" in sys.argv and not is_admin():
        sys.argv.remove("--admin")
        if relaunch_as_admin():
            return 0
    # Отдельный AppUserModelID — корректная иконка/группировка на панели задач
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("PCCleanerPro.MVP")
    except (AttributeError, OSError):
        pass

    app = QApplication(sys.argv)
    app.setApplicationName("PC Cleaner Pro")
    base_dir = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    ico = os.path.join(base_dir, "assets", "app.ico")
    if os.path.isfile(ico):
        app.setWindowIcon(QIcon(ico))
    apply_dark_theme(app)
    win = MainWindow()
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())

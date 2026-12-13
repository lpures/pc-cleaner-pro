"""Тёмная тема (Fusion + QSS). Палитра в духе Fluent / Radix."""

BG = "#111113"
SURFACE = "#18191b"
SURFACE_2 = "#212225"
BORDER = "#2e3035"
TEXT = "#edeef0"
TEXT_DIM = "#9ba1a6"
ACCENT = "#3e63dd"
ACCENT_HOVER = "#5472e4"
DANGER = "#e5484d"

STYLESHEET = f"""
* {{ font-family: 'Segoe UI', sans-serif; font-size: 10pt; color: {TEXT}; }}
QMainWindow, QWidget#root {{ background: {BG}; }}
QWidget {{ background: transparent; }}

QFrame#card {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 12px;
}}
QLabel#cardTitle {{ color: {TEXT_DIM}; font-size: 9pt; }}
QLabel#cardValue {{ font-size: 18pt; font-weight: 600; }}
QLabel#cardSub {{ color: {TEXT_DIM}; font-size: 9pt; }}
QLabel#h1 {{ font-size: 16pt; font-weight: 600; }}
QLabel#dim {{ color: {TEXT_DIM}; }}
QFrame#banner {{ background: #3b2a0b; border: 1px solid #6b4a10; border-radius: 8px; }}

QPushButton {{
    background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 8px;
    padding: 7px 14px;
}}
QPushButton:hover {{ background: #2a2c30; }}
QPushButton:disabled {{ color: #5c6066; }}
QPushButton#primary {{ background: {ACCENT}; border-color: {ACCENT}; font-weight: 600; }}
QPushButton#primary:hover {{ background: {ACCENT_HOVER}; }}
QPushButton#danger {{ background: {DANGER}; border-color: {DANGER}; font-weight: 600; }}
QPushButton#danger:hover {{ background: #ec5d61; }}
QPushButton#danger:disabled {{ background: #4a2426; border-color: #4a2426; }}

QLineEdit, QComboBox, QSpinBox {{
    background: {SURFACE_2}; border: 1px solid {BORDER}; border-radius: 8px; padding: 6px 10px;
}}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus {{ border-color: {ACCENT}; }}
QComboBox QAbstractItemView {{
    background: {SURFACE_2}; border: 1px solid {BORDER}; selection-background-color: {ACCENT};
}}
QCheckBox::indicator {{ width: 16px; height: 16px; border-radius: 4px;
    border: 1px solid {BORDER}; background: {SURFACE_2}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; }}

QTableView {{
    background: {SURFACE}; alternate-background-color: #1c1d20;
    border: 1px solid {BORDER}; border-radius: 12px; gridline-color: transparent;
    selection-background-color: #26335e; selection-color: {TEXT};
}}
QTableView::item {{ padding: 4px 8px; border: none; }}
QHeaderView::section {{
    background: {SURFACE}; color: {TEXT_DIM}; border: none; border-bottom: 1px solid {BORDER};
    padding: 8px; font-weight: 600;
}}
QTableCornerButton::section {{ background: {SURFACE}; border: none; }}

QProgressBar {{
    background: {SURFACE_2}; border: none; border-radius: 4px; height: 8px; text-align: center;
    color: transparent;
}}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 4px; }}

QScrollBar:vertical {{ background: transparent; width: 10px; margin: 2px; }}
QScrollBar::handle:vertical {{ background: #3a3d42; border-radius: 4px; min-height: 30px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 2px; }}
QScrollBar::handle:horizontal {{ background: #3a3d42; border-radius: 4px; min-width: 30px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}

QMenu {{ background: {SURFACE_2}; border: 1px solid {BORDER}; padding: 4px; }}
QMenu::item {{ padding: 6px 18px; border-radius: 4px; }}
QMenu::item:selected {{ background: {ACCENT}; }}
QDialog {{ background: {BG}; }}
QListWidget {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 8px; }}
QToolTip {{ background: {SURFACE_2}; color: {TEXT}; border: 1px solid {BORDER}; }}
QStatusBar {{ background: {SURFACE}; color: {TEXT_DIM}; }}
"""


def apply_dark_theme(app) -> None:
    from PySide6.QtGui import QColor, QPalette
    app.setStyle("Fusion")
    pal = QPalette()
    for role, color in (
        (QPalette.Window, BG), (QPalette.WindowText, TEXT), (QPalette.Base, SURFACE),
        (QPalette.AlternateBase, SURFACE_2), (QPalette.Text, TEXT), (QPalette.Button, SURFACE_2),
        (QPalette.ButtonText, TEXT), (QPalette.Highlight, ACCENT), (QPalette.HighlightedText, TEXT),
        (QPalette.ToolTipBase, SURFACE_2), (QPalette.ToolTipText, TEXT),
    ):
        pal.setColor(role, QColor(color))
    app.setPalette(pal)
    app.setStyleSheet(STYLESHEET)

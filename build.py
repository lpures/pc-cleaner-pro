"""
Сборка автономного Windows-приложения PC Cleaner Pro.exe через PyInstaller.
Генерирует иконку assets/app.ico и собирает единый исполняемый файл без консоли.
"""
from __future__ import annotations

import os
import struct
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
ASSETS = os.path.join(ROOT, "assets")
ICO_PATH = os.path.join(ASSETS, "app.ico")


def make_icon(path: str) -> None:
    """Создаёт многоразмерную PNG-внутри-ICO иконку с помощью Qt (без Pillow)."""
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtCore import QBuffer, QIODevice, Qt
    from PySide6.QtGui import QColor, QGuiApplication, QImage, QLinearGradient, QPainter, QPainterPath, QPen

    app = QGuiApplication.instance() or QGuiApplication([])
    sizes = (256, 48, 32, 16)
    pngs: list[tuple[int, bytes]] = []
    for sz in sizes:
        img = QImage(sz, sz, QImage.Format_RGBA8888)
        img.fill(Qt.transparent)
        p = QPainter(img)
        p.setRenderHint(QPainter.Antialiasing)
        grad = QLinearGradient(0, 0, sz, sz)
        grad.setColorAt(0.0, QColor("#3e63dd"))
        grad.setColorAt(1.0, QColor("#1f3a93"))
        r = sz * 0.22
        pad = sz * 0.06
        path_bg = QPainterPath()
        path_bg.addRoundedRect(pad, pad, sz - 2 * pad, sz - 2 * pad, r, r)
        p.fillPath(path_bg, grad)

        # Щит / галочка внутри
        p.setPen(QPen(QColor("#ffffff"), max(1.5, sz * 0.085), Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawLine(int(sz * 0.28), int(sz * 0.52), int(sz * 0.44), int(sz * 0.68))
        p.drawLine(int(sz * 0.44), int(sz * 0.68), int(sz * 0.74), int(sz * 0.34))
        p.end()

        buf = QBuffer()
        buf.open(QIODevice.WriteOnly)
        img.save(buf, "PNG")
        pngs.append((sz, bytes(buf.data())))

    # Заголовок ICO + каталог + PNG-данные
    os.makedirs(os.path.dirname(path), exist_ok=True)
    header = struct.pack("<HHH", 0, 1, len(pngs))
    offset = 6 + 16 * len(pngs)
    entries, body = bytearray(), bytearray()
    for sz, data in pngs:
        wh = 0 if sz == 256 else sz
        entries += struct.pack("<BBBBHHII", wh, wh, 0, 0, 1, 32, len(data), offset)
        offset += len(data)
        body += data
    with open(path, "wb") as f:
        f.write(header + entries + body)


def main() -> int:
    make_icon(ICO_PATH)
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean",
        "--onefile", "--windowed",
        "--name", "PC Cleaner Pro",
        "--icon", ICO_PATH,
        "--add-data", f"{ICO_PATH};assets",
        "--paths", ROOT,
        os.path.join(ROOT, "main.py"),
    ]
    print("Running:", " ".join(cmd))
    return subprocess.call(cmd, cwd=ROOT)


if __name__ == "__main__":
    raise SystemExit(main())

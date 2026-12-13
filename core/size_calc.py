"""
Быстрый подсчёт размера папок.

os.scandir на Windows возвращает размер файла прямо из данных FindFirstFile,
поэтому дополнительный системный вызов stat() не нужен — это в разы быстрее
os.walk + os.path.getsize. Точки повторной обработки (junction/symlink)
пропускаются, чтобы не считать данные дважды и не уйти в бесконечный цикл.
"""
from __future__ import annotations

import os
import stat
import threading

FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def is_reparse(entry: os.DirEntry) -> bool:
    try:
        return bool(entry.stat(follow_symlinks=False).st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return True


def folder_size(path: str, cancel: threading.Event | None = None,
                collect_exes: list[str] | None = None, exe_limit: int = 300) -> int:
    """
    Итеративный (без рекурсии) подсчёт размера папки.
    collect_exes — если передан список, в него складываются относительные пути .exe
    (нужно для поиска главного исполняемого файла и Prefetch).
    """
    total = 0
    if not path or not os.path.isdir(path):
        return 0
    stack = [path]
    while stack:
        if cancel is not None and cancel.is_set():
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not is_reparse(entry):
                                stack.append(entry.path)
                        else:
                            st = entry.stat(follow_symlinks=False)
                            total += st.st_size
                            if (collect_exes is not None and len(collect_exes) < exe_limit
                                    and entry.name.lower().endswith(".exe")):
                                collect_exes.append(os.path.relpath(entry.path, path))
                    except OSError:
                        continue
        except OSError:
            # Нет доступа — пропускаем (без прав администратора это нормально)
            continue
    return total


def file_size(path: str) -> int:
    try:
        st = os.stat(path)
        return st.st_size if stat.S_ISREG(st.st_mode) else folder_size(path)
    except OSError:
        return 0

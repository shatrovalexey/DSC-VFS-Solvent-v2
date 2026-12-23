"""Централизованное логирование вместо разрозненных print.

Логи пишутся в stdout (как раньше). Дополнительно, если задан `log_file`,
включается запись в файл с ротацией (RotatingFileHandler): при достижении
`log_max_bytes` создаётся ротационный файл, хранится `log_backup_count` файлов.
"""

from __future__ import annotations

import logging
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

_CONFIGURE_FORMAT = "%(asctime)s [%(levelname)s] %(name)s: %(message)s"


def setup_logging(
    level: str = "INFO",
    log_file: str | Path | None = None,
    log_max_bytes: int = 5 * 1024 * 1024,
    log_backup_count: int = 5,
) -> logging.Logger:
    """Настроить корневой логгер приложения.

    `level` — уровень логирования. Если `log_file` не пустой — дополнительно
    включается запись в файл с ротацией (каталог создаётся при необходимости).
    Вызов идемпотентен: при повторном вызове конфигурация не дублируется.
    """
    root = logging.getLogger()
    if not root.handlers:
        formatter = logging.Formatter(_CONFIGURE_FORMAT)
        stream = logging.StreamHandler(sys.stdout)
        stream.setFormatter(formatter)
        root.addHandler(stream)

        if log_file:
            path = Path(log_file)
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                file_handler = RotatingFileHandler(
                    str(path),
                    maxBytes=int(log_max_bytes),
                    backupCount=int(log_backup_count),
                    encoding="utf-8",
                )
                file_handler.setFormatter(formatter)
                root.addHandler(file_handler)
            except OSError:
                # Каталог/файл недоступны — продолжаем писать только в stdout.
                pass

    root.setLevel(str(level).upper())
    return logging.getLogger("dsc_vfs_solvent")


def get_logger(name: str = "dsc_vfs_solvent") -> logging.Logger:
    return logging.getLogger(name)
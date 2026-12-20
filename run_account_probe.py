"""Отдельный процесс периодической проверки доступности аккаунтов.

Запускается как отдельный контейнер `account-watcher` в docker-compose, чтобы
управлять проверкой независимо от веб-процесса (`app`): правишь/перезапускаешь
только watcher, `app` не трогается.

Ограничение крипто-модели (см. storage/prober.py): пароль аккаунта зашифрован
`user_key` пользователя, который не хранится в БД и появляется в памяти только
на время активности пользователя (по X-VFS-Key). В отдельном процессе ключей
большинства пользователей нет, поэтому полная аутентификация невозможна.
Watcher проверяет аккаунты, чей пароль удаётся получить без ключа (пустой
`password_cipher`), а для остальных оставляет метку как есть. Полноценную
проверку с аутентификацией выполняет встроенный `AccountProber` внутри `app`
(там доступны ключи активных пользователей).

Запуск: python run_account_probe.py [--interval N] [--once]
"""

from __future__ import annotations

import argparse
import sys
import time

from dsc_vfs_solvent.api import deps
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.storage.prober import AccountProber


def main() -> int:
    parser = argparse.ArgumentParser(description="Проверка доступности аккаунтов")
    parser.add_argument(
        "--once", action="store_true", help="Выполнить один проход и выйти"
    )
    parser.add_argument(
        "--interval", type=int, default=None,
        help="Интервал между проходами (сек), переопределяет настройку",
    )
    args = parser.parse_args()

    settings = AppSettings.load()
    settings.ensure_dirs()
    deps.app_state.settings = settings
    deps.app_state.db = Database(settings.database_url())
    deps.app_state.db.create_all()

    prober = AccountProber(settings, interval_seconds=args.interval)
    if args.once:
        prober.probe_now()
        return 0

    prober.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        prober.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
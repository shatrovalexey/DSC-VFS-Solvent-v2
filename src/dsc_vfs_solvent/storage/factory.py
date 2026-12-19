"""Единый источник создания драйверов хранилищ.

Один модуль, отвечающий за выбор и создание экземпляра `StorageDriver` по типу
аккаунта. Вся логика «какой драйвер для какого driver» сосредоточена здесь
(DRY + OCP): добавление нового типа хранилища сводится к правке реестра
`DRIVER_CLASSES` и экспорту класса в `storage/__init__.py`.
"""

from __future__ import annotations

from dsc_vfs_solvent.models import Account
from dsc_vfs_solvent.storage.base import StorageDriver
from dsc_vfs_solvent.storage.ftp import FTPDriver
from dsc_vfs_solvent.storage.ftps import FTPSDriver
from dsc_vfs_solvent.storage.imap import IMAPDriver
from dsc_vfs_solvent.storage.s3 import S3Driver
from dsc_vfs_solvent.storage.sftp import SFTPDriver
from dsc_vfs_solvent.storage.smb import SMBDriver
from dsc_vfs_solvent.storage.vk import VKDriver
from dsc_vfs_solvent.storage.webdav import WebDAVDriver

# Реестр «тип драйвера → класс». Единственное место, где указаны все типы;
# неизвестный тип откатывается на IMAPDriver (как было исторически).
DRIVER_CLASSES: dict[str, type[StorageDriver]] = {
    "ftp": FTPDriver,
    "ftps": FTPSDriver,
    "sftp": SFTPDriver,
    "webdav": WebDAVDriver,
    "s3": S3Driver,
    "vk": VKDriver,
    "smb": SMBDriver,
    "imap": IMAPDriver,
}

# Все поддерживаемые типы драйверов (для валидации полей аккаунта).
ALL_DRIVERS: frozenset[str] = frozenset(DRIVER_CLASSES)


def build_driver(
    account: Account,
    password: str,
    chunk_size: int,
    storage_timeouts: dict[str, dict[str, int]] | None = None,
    op_retries: int = 3,
    retry_delay: float = 1.0,
    proxy_url: str = "",
) -> StorageDriver:
    """Создать экземпляр драйвера для аккаунта.

    Выбирает класс по `account.driver` из реестра `DRIVER_CLASSES`
    (неизвестный тип — IMAPDriver) и возвращает экземпляр с переданным
    (уже расшифрованным) паролем. Пароль НЕ расшифровывается здесь — это
    обязанность вызывающего (фабрики зависят, знают user_key или словарь
    паролей публичной ссылки).

    `storage_timeouts` — словарь дефолтных таймаутов по типу драйвера
    (обычно из `AppSettings.storage_timeouts`): {driver: {"connect": N, "op": N}}.
    Таймауты для аккаунта резолвятся так: явное значение аккаунта
    (timeout_connect/timeout_op), иначе дефолт по типу из `storage_timeouts`",
    иначе — встроенный дефолт драйвера.

    `op_retries` — число повторов операции (store/fetch/purge), `retry_delay` —
    пауза (секунды) между попытками. Берутся из `AppSettings.storage_retries`.
    """
    driver_cls = DRIVER_CLASSES.get(account.driver, IMAPDriver)
    defaults = (storage_timeouts or {}).get(account.driver) or {}
    timeout_connect = account.timeout_connect or defaults.get("connect")
    timeout_op = account.timeout_op or defaults.get("op")
    return driver_cls(
        account=account,
        password=password,
        chunk_size=chunk_size,
        timeout_connect=timeout_connect,
        timeout_op=timeout_op,
        op_retries=op_retries,
        retry_delay=retry_delay,
        proxy_url=proxy_url,
    )
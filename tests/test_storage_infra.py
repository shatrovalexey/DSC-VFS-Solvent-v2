"""Автотесты инфраструктуры хранения: фабрика драйверов и кэш соединений.

Покрывают `build_driver` (registry выбора класса по типу аккаунта) и
`DriverCache` (TTL-кэш авторизованных драйверов, повторное использование,
эвикция по сроку, сброс). Никаких внешних подключений не делается — фабрика
и кэш тестируются с подставной (фейковой) фабрикой драйверов.
"""

from __future__ import annotations

import pytest

from dsc_vfs_solvent.models import Account
from dsc_vfs_solvent.storage.base import StorageDriver
from dsc_vfs_solvent.storage.driver_cache import DriverCache
from dsc_vfs_solvent.storage.factory import ALL_DRIVERS, build_driver

# Все типы драйверов, зарегистрированные в реестре фабрики.
EXPECTED_DRIVERS = {"ftp", "ftps", "sftp", "webdav", "s3", "vk", "smb", "imap"}


def _make_account(driver: str, account_id: int = 1) -> Account:
    return Account(
        user_id=1,
        driver=driver,
        label=f"t-{driver}",
        host="host",
        port=0,
        login="login",
        password_cipher="",
        path="_vfs",
        enabled=True,
        id=account_id,
    )


# ---------------------------------------------------------------------------
# build_driver (фабрика)
# ---------------------------------------------------------------------------


def test_factory_registry_covers_all_drivers():
    """Реестр фабрики содержит все поддерживаемые типы хранилищ."""
    assert EXPECTED_DRIVERS <= set(ALL_DRIVERS)


@pytest.mark.parametrize(
    "driver,expected",
    [
        ("ftp", "FTPDriver"),
        ("ftps", "FTPSDriver"),
        ("sftp", "SFTPDriver"),
        ("webdav", "WebDAVDriver"),
        ("s3", "S3Driver"),
        ("vk", "VKDriver"),
        ("smb", "SMBDriver"),
        ("imap", "IMAPDriver"),
    ],
)
def test_factory_builds_right_class(driver, expected):
    """build_driver возвращает класс, соответствующий типу аккаунта."""
    drv = build_driver(
        account=_make_account(driver),
        password="p",
        chunk_size=1 << 20,
        op_retries=1,
        retry_delay=0,
    )
    assert type(drv).__name__ == expected


def test_factory_unknown_driver_falls_back_to_imap():
    """Неизвестный тип аккаунта откатывается на IMAPDriver."""
    drv = build_driver(
        account=_make_account("unknown-xyz"),
        password="p",
        chunk_size=1 << 20,
    )
    assert type(drv).__name__ == "IMAPDriver"


def test_factory_passes_password_and_timeouts():
    """Пароль и таймауты передаются в драйвер корректно."""
    account = _make_account("ftp")
    account.timeout_connect = 0
    account.timeout_op = 0
    drv = build_driver(
        account=account,
        password="secret",
        chunk_size=2048,
        storage_timeouts={"ftp": {"connect": 11, "op": 22}},
        op_retries=5,
        retry_delay=0.5,
    )
    assert drv.password == "secret"
    assert drv.chunk_size == 2048
    assert drv.timeout_connect == 11
    assert drv.timeout_op == 22


def test_factory_account_explicit_timeout_wins():
    """Явный таймаут аккаунта приоритетнее дефолта по типу."""
    account = _make_account("sftp")
    account.timeout_connect = 99
    drv = build_driver(
        account=account, password="p", chunk_size=1024,
        storage_timeouts={"sftp": {"connect": 11, "op": 22}},
    )
    assert drv.timeout_connect == 99
    assert drv.timeout_op == 22


# ---------------------------------------------------------------------------
# DriverCache
# ---------------------------------------------------------------------------


class _FakeDriver(StorageDriver):
    """Мини-драйвер, не выполняющий сетевых операций, с счётчиком finish()."""

    created = 0

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.finished = 0
        _FakeDriver.created += 1

    def _connect(self) -> None:
        return None

    def _do_store(self, message: bytes) -> str:
        return "rid"

    def _do_fetch(self, remote_id: str) -> bytes:
        return b""

    def _do_purge(self, remote_id: str) -> bool:
        return True

    def finish(self) -> None:
        self.finished += 1


def _fake_factory(account):
    def factory(acc):
        return _FakeDriver(
            account=acc, password="p", chunk_size=1024, max_attempts=1,
            op_retries=0, retry_delay=0,
        )
    return factory(account)


def test_driver_cache_reuses_same_instance():
    """Повторный get(account) не создаёт новый драйвер."""
    cache = DriverCache(_fake_factory, ttl=300)
    account = _make_account("ftp", account_id=7)
    d1, _ = cache.get(account)
    d2, _ = cache.get(account)
    assert d1 is d2


def test_driver_cache_creates_separate_for_accounts():
    """Разные аккаунты получают разные драйверы."""
    cache = DriverCache(_fake_factory, ttl=300)
    a = _make_account("ftp", account_id=7)
    b = _make_account("ftp", account_id=8)
    d1, _ = cache.get(a)
    d2, _ = cache.get(b)
    assert d1 is not d2


def test_driver_cache_evicts_after_ttl():
    """По истечении TTL драйвер закрывается и пересоздаётся."""
    _FakeDriver.created = 0
    cache = DriverCache(_fake_factory, ttl=0)  # немедленный TTL
    account = _make_account("ftp", account_id=7)
    d1, _ = cache.get(account)
    assert _FakeDriver.created == 1
    # TTL=0: сразу истёк, но get повторно должен пересоздать.
    d2, _ = cache.get(account)
    assert d1 is not d2
    assert d1.finished >= 1  # старый закрыт
    assert _FakeDriver.created == 2


def test_driver_cache_close_finishes_all():
    """close() закрывает все кэшированные драйверы."""
    cache = DriverCache(_fake_factory, ttl=300)
    cache.get(_make_account("ftp", account_id=1))
    cache.get(_make_account("ftp", account_id=2))
    drivers = list(cache._drivers.values())
    assert all(d[0].finished == 0 for d in drivers)
    cache.close()
    assert all(d[0].finished == 1 for d in drivers)
    assert cache._drivers == {}
    assert cache._locks == {}


def test_driver_cache_drop_removes_entry():
    """drop(account_id) убирает драйвер из кэша и закрывает его."""
    cache = DriverCache(_fake_factory, ttl=300)
    account = _make_account("ftp", account_id=7)
    d1, _ = cache.get(account)
    cache.drop(7)
    assert account.id not in cache._drivers
    assert d1.finished == 1
    # повторный get создаёт новый экземпляр
    d2, _ = cache.get(account)
    assert d1 is not d2
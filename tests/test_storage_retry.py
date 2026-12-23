"""Тесты механизма повторов операций хранилища (StorageDriver._run_with_retry).

Проверяют, что store/fetch/purge повторяются при StorageError с
переподключением между попытками, что число попыток управляется настройкой
op_retries, а `_should_retry` позволяет прекратить повторы для неустранимых
ошибок без траты попыток.
"""

from __future__ import annotations

from unittest import mock

import pytest

from dsc_vfs_solvent.models import Account
from dsc_vfs_solvent.storage.base import StorageDriver, StorageError

# -- Конкретный подкласс (реализует абстрактные методы) ----------------------


class _ConcreteDriver(StorageDriver):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.connect_calls = 0
        self.store_calls = 0
        self._fail_times = 0
        self._connect_fail_times = 0

    def _connect(self) -> None:
        self.connect_calls += 1
        if self._connect_fail_times > 0:
            self._connect_fail_times -= 1
            raise StorageError("down")

    def fail_connect(self, times: int) -> None:
        """Сколько раз подряд _connect бросает StorageError до успеха."""
        self._connect_fail_times = times

    def fail_store(self, times: int) -> None:
        """Сколько раз подряд _do_store бросает StorageError до успеха."""
        self._fail_times = times

    def _do_store(self, message: bytes) -> str:
        self.store_calls += 1
        if self._fail_times > 0:
            self._fail_times -= 1
            raise StorageError("transient")
        return "OK"

    def _do_fetch(self, remote_id: str) -> bytes:
        return b"data"

    def _do_purge(self, remote_id: str) -> bool:
        return True

    def finish(self) -> None:
        return None


def _driver(op_retries: int = 3, retry_delay: float = 0.0) -> _ConcreteDriver:
    return _ConcreteDriver(
        account=Account(user_id=1, driver="t", host="h", port=0, login="u"),
        password="",
        chunk_size=1024,
        max_attempts=3,
        op_retries=op_retries,
        retry_delay=retry_delay,
    )


# -- Поведение ---------------------------------------------------------------


def test_store_retries_on_transient_error_and_recovers():
    d = _driver(op_retries=3)
    d.fail_store(times=2)  # 2 ошибки, затем успех на 3-й попытке
    assert d.store(b"x") == "OK"
    # Исходная попытка + 2 повтора = 3 вызова _do_store.
    assert d.store_calls == 3
    # Между повторами соединение переподключается (prepare через _reconnect).
    assert d.connect_calls >= 2


def test_store_raises_after_retries_exhausted():
    d = _driver(op_retries=2)
    d.fail_store(times=10)  # всегда падает
    with pytest.raises(StorageError):
        d.store(b"x")
    # 1 исходная + 2 повтора = 3 попытки (op_retries=2).
    assert d.store_calls == 3


def test_op_retries_zero_means_single_attempt():
    d = _driver(op_retries=0)
    d.fail_store(times=1)
    with pytest.raises(StorageError):
        d.store(b"x")
    assert d.store_calls == 1


def test_should_retry_false_stops_without_extra_attempts():
    d = _driver(op_retries=5)
    d._should_retry = lambda err: False
    d.fail_store(times=1)
    with pytest.raises(StorageError):
        d.store(b"x")
    assert d.store_calls == 1  # без повторов


def test_retry_delay_applied_between_attempts():
    d = _driver(op_retries=2, retry_delay=0.05)
    d.fail_store(times=1)
    with mock.patch("dsc_vfs_solvent.storage.base.time.sleep") as slep:
        assert d.store(b"x") == "OK"
        assert slep.call_count >= 1


def test_connect_backoff_grows_with_attempt():
    """Пауза между попытками подключения растёт: retry_delay * attempt."""
    d = _ConcreteDriver(
        account=Account(user_id=1, driver="t", host="h", port=0, login="u"),
        password="", chunk_size=1024, max_attempts=3, retry_delay=0.5,
    )
    d.fail_connect(times=3)
    with (
        mock.patch("dsc_vfs_solvent.storage.base.time.sleep") as slep,
        pytest.raises(StorageError),
    ):
        d.prepare()
    # 3 попытки, 2 паузы: 0.5*1, 0.5*2.
    args = [c.args[0] for c in slep.call_args_list]
    assert args == [0.5, 1.0]


def test_retry_backoff_grows_with_attempt():
    """Пауза между операционными повторами растёт: retry_delay * (попытка)."""
    d = _driver(op_retries=2, retry_delay=0.5)
    d.fail_store(times=3)  # исходная + 2 повтора всегда падают
    with (
        mock.patch("dsc_vfs_solvent.storage.base.time.sleep") as slep,
        pytest.raises(StorageError),
    ):
        d.store(b"x")
    # Повторов 2 (attempt+1 =1,2): паузы 0.5, 1.0.
    args = [c.args[0] for c in slep.call_args_list]
    assert args == [0.5, 1.0]


def test_connect_retries_with_delay():
    d = _ConcreteDriver(
        account=Account(user_id=1, driver="t", host="h", port=0, login="u"),
        password="", chunk_size=1024, max_attempts=3, retry_delay=0.0,
    )
    d.fail_connect(times=2)  # 2 ошибки, затем успех на 3-й попытке
    with mock.patch("dsc_vfs_solvent.storage.base.time.sleep"):
        d.prepare()
    assert d.connect_calls == 3
    assert d._connect_fail_times == 0


def test_connect_raises_after_all_attempts():
    d = _ConcreteDriver(
        account=Account(user_id=1, driver="t", host="h", port=0, login="u"),
        password="", chunk_size=1024, max_attempts=3, retry_delay=0.0,
    )
    d.fail_connect(times=10)  # всегда падает
    with mock.patch("dsc_vfs_solvent.storage.base.time.sleep"), pytest.raises(StorageError):
        d.prepare()
    assert d.connect_calls == 3  # все max_attempts исчерпаны
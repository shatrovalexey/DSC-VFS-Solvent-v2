"""Автотесты изолированного worker-процесса для операций с частями файлов.

Проверяют клиент `ChunkWorkerClient`: фолбэк на inline при выключенном worker,
стол из фактического запуска worker-процесса (start) и его остановку (stop).
Реальное хранилище не используется — драйверы в worker подменяются стабом,
т.к. worker работает в отдельном процессе и строится из переданных настроек.
"""

from __future__ import annotations

from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.storage.base import StorageError
from dsc_vfs_solvent.storage.worker import (
    OP_INIT_USER,
    OP_STORE_CHUNK,
    ChunkWorkerClient,
)


def _settings(worker_enabled=True) -> AppSettings:
    return AppSettings(worker_enabled=worker_enabled, db_host="127.0.0.1",
                       db_name="dsc_vfs_solvent_test_unused")


def test_disabled_falls_back_to_inline():
    """При worker_enabled=False dispatch вызывает inline-фолбэк (без процесса)."""
    calls = []

    def fallback(op, payload):
        calls.append(op)
        return {"ok": True, "fallback": True}

    client = ChunkWorkerClient(_settings(worker_enabled=False), fallback=fallback)
    assert client.enabled is False
    # dispatch без включённого worker и без запущенного процесса -> в фолбэк.
    result = client.dispatch(OP_INIT_USER, {"user_id": 1, "user_key": "k"})
    assert calls == [OP_INIT_USER]
    assert result["fallback"] is True


def test_dispatch_raises_when_worker_off_and_no_fallback():
    """Без фолбэка и без worker dispatch бросает StorageError."""
    client = ChunkWorkerClient(_settings(worker_enabled=False), fallback=None)
    try:
        client.dispatch(OP_INIT_USER, {"user_id": 1, "user_key": "k"})
        assert False, "ожидался StorageError"
    except StorageError:
        pass


def test_start_stop_worker_process():
    """Worker-процесс реально запускается и корректно останавливается."""
    client = ChunkWorkerClient(_settings(worker_enabled=True))
    assert client.enabled is True
    client.start()
    assert client._process is not None
    assert client._process.is_alive()

    # shutdown через IPC.
    client.stop()
    # Процесс должен завершиться.
    proc = client._process
    if proc is not None:
        proc.join(timeout=3)
        assert not proc.is_alive()
    assert client._process is None
    assert client._conn is None


def test_dispatch_over_live_worker_init_user():
    """Отправка init_user через реальный запущенный worker не падает."""
    client = ChunkWorkerClient(_settings(worker_enabled=True))
    client.start()
    try:
        # init_user не требует БД/хранилища — просто кэширует ключ.
        client.dispatch(OP_INIT_USER, {"user_id": 7, "user_key": "abc"})
        # команда без данных аккаунта уйдёт в worker и вернёт ошибку StorageError
        # (аккаунт не найден), значит IPC работает, но не дошел до хранилища.
        try:
            client.dispatch(OP_STORE_CHUNK, {"user_id": 7, "account_id": 999,
                                             "chunk": b"x"})
            assert False, "ожидался StorageError (аккаунт не найден)"
        except StorageError:
            pass
    finally:
        client.stop()
"""Автотесты изолированного worker-процесса для операций с частями файлов.

Проверяют клиент `ChunkWorkerClient`: фолбэк на inline при выключенном worker,
реальный запуск/остановку worker-процесса и передачу команды через IPC.
Реальное хранилище не используется — worker (в отдельном процессе) пытается
найти аккаунт и корректно сообщает об ошибке через IPC, что подтверждает
работоспособность канала.

Дизайн (вариант B): `user_key` в worker НЕ передаётся; пароль аккаунта
расшифровывает основной процесс и передаёт его внутри команды (`password`).
"""

from __future__ import annotations

from unittest import mock

from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.storage.base import StorageError
from dsc_vfs_solvent.storage.manager import StorageManager
from dsc_vfs_solvent.storage.worker import (
    OP_PURGE_CHUNK,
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
    result = client.dispatch(OP_STORE_CHUNK, {"user_id": 1, "account_id": 5,
                                              "payload": b"x", "password": "p"})
    assert calls == [OP_STORE_CHUNK]
    assert result["fallback"] is True


def test_dispatch_raises_when_worker_off_and_no_fallback():
    """Без фолбэка и без worker dispatch бросает StorageError."""
    client = ChunkWorkerClient(_settings(worker_enabled=False), fallback=None)
    try:
        client.dispatch(OP_STORE_CHUNK, {"user_id": 1, "account_id": 5,
                                         "payload": b"x", "password": "p"})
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

    client.stop()
    proc = client._process
    if proc is not None:
        proc.join(timeout=3)
        assert not proc.is_alive()
    assert client._process is None
    assert client._conn is None


def test_dispatch_over_live_worker_store_chunk():
    """store_chunk через реальный worker: канал жив, ошибка приходит по IPC."""
    client = ChunkWorkerClient(_settings(worker_enabled=True))
    client.start()
    try:
        try:
            client.dispatch(
                OP_STORE_CHUNK,
                {"user_id": 7, "account_id": 999, "payload": b"data",
                 "password": "secret"},
            )
            assert False, "ожидался StorageError (worker вернул ошибку)"
        except StorageError:
            # Любая ошибка, пришедшая от worker через IPC (например, аккаунт
            # не найден или нет доступа к БД) — доказывает, что канал живой.
            pass
    finally:
        client.stop()


def _client_with_broken_conn(fallback=None, fallback_mode="auto"):
    """Клиент с «фейковым» сломанным IPC-каналом (recv бросает OSError)."""
    client = ChunkWorkerClient(_settings(worker_enabled=True), fallback=fallback,
                               fallback_mode=fallback_mode)

    class _Broken:
        def send(self, msg):
            pass

        def recv(self):
            raise OSError("pipe broken")

    client._conn = _Broken()
    return client


def test_auto_fallback_on_broken_worker():
    """fallback_mode='auto': при сломанном канале — inline-фолбэк."""
    calls = []

    def fallback(op, payload):
        calls.append(op)
        return {"ok": True, "fallback": True}

    client = _client_with_broken_conn(fallback=fallback, fallback_mode="auto")
    result = client.dispatch(OP_STORE_CHUNK, {"user_id": 1, "account_id": 5,
                                              "payload": b"x", "password": "p"})
    assert calls == [OP_STORE_CHUNK]
    assert result["fallback"] is True


def test_strict_raises_on_broken_worker():
    """fallback_mode='strict': при сломанном канале — StorageError, не фолбэк."""
    client = _client_with_broken_conn(fallback=None, fallback_mode="strict")
    try:
        client.dispatch(OP_STORE_CHUNK, {"user_id": 1, "account_id": 5,
                                         "payload": b"x", "password": "p"})
        assert False, "ожидался StorageError (strict)"
    except StorageError:
        pass


# ---------------------------------------------------------------------------
# Интеграция: StorageManager маршрутизирует store/purge через worker
# ---------------------------------------------------------------------------


class _FakeWorker:
    """Мини-имитация активного worker: dispatch записывает вызовы."""

    enabled = True

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict]] = []

    def healthy(self) -> bool:
        return True

    def dispatch(self, op: str, payload: dict) -> dict:
        self.calls.append((op, payload))
        if op == OP_STORE_CHUNK:
            return {"remote_id": "worker-remote-1"}
        if op == OP_PURGE_CHUNK:
            return {"ok": True}
        return {"ok": True}


class _FakeSession:
    """Фейковая сессия БД: ничего реально не сохраняет (для FileNode)."""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def add(self, obj):
        return None

    def flush(self):
        return None


class _FakeDB:
    """Фейковый Database с session() (для записи FileNode в store)."""

    def session(self):
        return _FakeSession()

    def record_upload_log(self, **kw):
        return None


def _active_manager(worker):
    """StorageManager с активным worker (worker как транспорт)."""
    mgr = StorageManager(db=_FakeDB(), chunk_size=1024)
    mgr.chunk_worker = worker
    mgr._account_password = lambda account_id, user_id: "acc-pw"
    return mgr


def test_manager_store_routes_through_worker():
    """При активном worker store части идёт через dispatch (не через драйвер)."""
    worker = _FakeWorker()
    mgr = _active_manager(worker)
    account = mock.Mock()
    account.id = 5
    account.driver = "ftp"

    pos = mgr._store_chunk_once(
        chunk=b"hello-chunk", account=account, position=0,
        file_id="file-1", pool=None, user_id=7,
    )
    assert pos == 0
    assert len(worker.calls) == 1
    op, payload = worker.calls[0]
    assert op == OP_STORE_CHUNK
    assert payload["account_id"] == 5
    assert payload["user_id"] == 7
    assert payload["password"] == "acc-pw"
    # payload — это зашифрованный чанк (крипто-модель осталась в менеджере).
    assert isinstance(payload["payload"], bytes)
    assert payload["payload"] != b"hello-chunk"


def test_manager_purge_route_through_worker():
    """`_purge_remote` при активном worker шлёт purge в dispatch."""
    worker = _FakeWorker()
    mgr = _active_manager(worker)
    account = mock.Mock()
    account.id = 9

    result = mgr._purge_remote(account, "remote-xyz", user_id=7)
    assert result is True
    assert len(worker.calls) == 1
    op, payload = worker.calls[0]
    assert op == OP_PURGE_CHUNK
    assert payload["remote_id"] == "remote-xyz"
    assert payload["account_id"] == 9
    assert payload["password"] == "acc-pw"
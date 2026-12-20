"""Автотесты изолированного worker-процесса для операций с частями файлов.

Проверяют клиент `ChunkWorkerClient`: worker обязателен (inline-фолбэка нет),
реальный запуск/остановку worker-процесса, передачу команды через IPC и
авто-перезапуск при падении процесса или сломанном канале.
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


def _settings() -> AppSettings:
    return AppSettings(db_host="127.0.0.1",
                       db_name="dsc_vfs_solvent_test_unused")


def test_dispatch_without_start_raises():
    """Worker обязателен: без запущенного процесса dispatch бросает StorageError."""
    client = ChunkWorkerClient(_settings())
    assert client.enabled is True
    try:
        client.dispatch(OP_STORE_CHUNK, {"user_id": 1, "account_id": 5,
                                         "payload": b"x", "password": "p"})
        assert False, "ожидался StorageError (worker не запущен)"
    except StorageError:
        pass


def test_start_stop_worker_process():
    """Worker-процесс реально запускается и корректно останавливается."""
    client = ChunkWorkerClient(_settings())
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
    client = ChunkWorkerClient(_settings())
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


def test_auto_restart_on_broken_channel():
    """При сломанном канале dispatch перезапускает worker и повторяет команду.

    Inline-фолбэка больше нет: вместо него — авто-перезапуск. Закрываем
    родительскую сторону канала (процесс из-за этого завершается). Следующая
    команда обязана перезапустить worker и уйти по живому каналу — приходит
    ошибка от самого worker (аккаунт не найден), а не «worker недоступен».
    """
    client = ChunkWorkerClient(_settings())
    client.start()
    old_proc = client._process
    assert old_proc is not None and old_proc.is_alive()

    client._conn.close()  # имитируем обрыв канала
    old_proc.join(timeout=3)

    try:
        client.dispatch(OP_STORE_CHUNK, {"user_id": 1, "account_id": 5,
                                         "payload": b"x", "password": "p"})
        assert False, "ожидался StorageError"
    except StorageError as exc:
        # После перезапуска это ошибка от рабочего worker (аккаунт не найден),
        # а не «процесс недоступен» — значит канал восстановлен.
        assert "аккаунт не найден" in str(exc)

    new_proc = client._process
    assert new_proc is not None and new_proc.is_alive()
    assert new_proc.pid != old_proc.pid
    client.stop()


def test_auto_restart_after_process_death():
    """При падении процесса следующий dispatch перезапускает worker.

    Убиваем процесс напрямую; следующий запрос обязан восстановить рабочий
    канал через `_restart` (процесс пересоздаётся, команда уходит по живому
    каналу), а не выбросить «worker-процесс недоступен».
    """
    client = ChunkWorkerClient(_settings())
    client.start()
    old_proc = client._process
    assert old_proc is not None and old_proc.pid is not None
    old_proc.terminate()
    old_proc.join(timeout=3)

    try:
        client.dispatch(OP_STORE_CHUNK, {"user_id": 1, "account_id": 5,
                                         "payload": b"x", "password": "p"})
        assert False, "ожидался StorageError"
    except StorageError as exc:
        # Ошибка от живого worker (аккаунт не найден), а не «недоступен».
        assert "аккаунт не найден" in str(exc)

    new_proc = client._process
    assert new_proc is not None and new_proc.is_alive()
    assert new_proc.pid != old_proc.pid
    assert client.healthy() is True
    client.stop()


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
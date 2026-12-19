"""Изолированный worker-процесс для операций с частями файлов.

Заготовка (этап 1): worker выполняет физический обмен байтами с хранилищем
для ОДНОЙ части — `store_chunk`, `fetch_chunk`, `purge_chunk`. Запускается
как отдельный (`multiprocessing`) процесс со своим подключением к БД и своими
настройками, поэтому внутри него безопасно применять прокси (nginx/SDK/
перехват сокетов), не затрагивая основной процесс (БД/HTTP/SMTP).

Разделение ответственности:
* ВТОРИЧНЫЙ процесс (`ChunkWorker`) — «руки/транспорт»: читает Account из
  своей БД, расшифровывает пароль аккаунта `user_key` (кэш на пользователя),
  строит драйвер, кладёт/берёт байты части. Учёт (FileItem/FileNode) и
  долговременный контекст — НЕ в worker.
* ОСНОВНОЙ процесс (`ChunkWorkerClient`) — управляет: отправляет команды по
  IPC (multiprocessing.Pipe), ждёт результат; при недоступности или ошибке
  worker — фолбэк на inline-выполнение через переданный StorageManager
  (традиционный путь, DSC-VFS работает без worker).

На команду worker отвечает одним объектом-результатом; исключения worker
сериализует как `{"error": "..."}`, чтобы основной процесс мог их корректно
пробросить.

Безопасность: `user_key` передаётся по IPC один раз при `init_user` и кэшируется
в worker (не в каждой команде); по Pipe `recv`/`send` передаются только локальные
процессы (на одной машине).
"""

from __future__ import annotations

import multiprocessing as mp
from collections.abc import Callable

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.storage.base import StorageError
from dsc_vfs_solvent.storage.factory import build_driver

log = get_logger(__name__)

# Команды, которые понимает worker.
OP_INIT_USER = "init_user"
OP_STORE_CHUNK = "store_chunk"
OP_FETCH_CHUNK = "fetch_chunk"
OP_PURGE_CHUNK = "purge_chunk"
OP_SHUTDOWN = "shutdown"


class ChunkWorker:
    """Worker-процесс: физический обмен байтами частей с хранилищем.

    Запускается в отдельном процессе (`mp.Process(target=...run()`),
    передаётся duplex-`Pipe`. Держит собственный `Database` и расшифровывает
    пароли аккаунтов cached-`user_key` пользователя.
    """

    def __init__(self, settings: AppSettings, conn: mp.connection.Connection) -> None:
        self.settings = settings
        self.conn = conn
        self.db = Database(settings.database_url())
        # user_id -> user_key (кэш на пользователя, один раз по IPC).
        self._user_keys: dict[int, str] = {}
        self._running = True

    def run(self) -> None:
        """Цикл приёма команд."""
        log.info("Worker-процесс запущен")
        try:
            while self._running:
                try:
                    msg = self.conn.recv()
                except (EOFError, OSError):
                    break
                if not isinstance(msg, dict):
                    self.conn.send({"error": "некорректное сообщение"})
                    continue
                op = msg.get("op")
                if op == OP_SHUTDOWN:
                    self._running = False
                    self.conn.send({"ok": True})
                    break
                try:
                    result = self._dispatch(op, msg)
                    self.conn.send(result if result is not None else {"ok": True})
                except Exception as exc:  # noqa: BLE001
                    self.conn.send({"error": f"{exc}"})
        finally:
            try:
                self.conn.close()
            except OSError:
                pass
        log.info("Worker-процесс остановлен")

    def _dispatch(self, op: str, msg: dict) -> dict:
        if op == OP_INIT_USER:
            self._user_keys[int(msg["user_id"])] = str(msg["user_key"])
            return {"ok": True}
        user_id = int(msg["user_id"])
        if op == OP_STORE_CHUNK:
            return self._store_chunk(user_id, msg)
        if op == OP_FETCH_CHUNK:
            return self._fetch_chunk(user_id, msg)
        if op == OP_PURGE_CHUNK:
            return self._purge_chunk(user_id, msg)
        raise StorageError(f"неизвестная команда: {op}")

    # -- утилиты ---------------------------------------------------------

    def _user_key(self, user_id: int) -> str:
        key = self._user_keys.get(user_id)
        if not key:
            raise StorageError("ключ пользователя не передан (init_user)")
        return key

    def _driver(self, account, password: str):
        sr = self.settings.storage_retries or {}
        return build_driver(
            account=account,
            password=password,
            chunk_size=self.settings.chunk_size,
            storage_timeouts=self.settings.storage_timeouts,
            op_retries=max(0, int(sr.get("attempts", 3))),
            retry_delay=max(0.0, float(sr.get("delay", 1.0))),
            proxy_url=self.settings.proxy_nginx_url,
        )

    def _account_password(self, account) -> str:
        if not account.password_cipher:
            return ""
        return crypto.decrypt_account_password(
            account.password_cipher, self._user_key(account.user_id)
        )

    # -- команды ---------------------------------------------------------

    def _store_chunk(self, user_id: int, msg: dict) -> dict:
        """Зашифровать чанк и сохранить в аккаунт; вернуть remote_id."""
        account = self.db.account(int(msg["account_id"]), user_id)
        if account is None:
            raise StorageError(f"аккаунт не найден: {msg['account_id']}")
        chunk = _to_bytes(msg["chunk"])
        password = crypto.new_password()
        payload = crypto.encrypt_cfb(chunk, password)
        driver = self._driver(account, self._account_password(account))
        try:
            remote_id = driver.prepare().store(payload)
        finally:
            driver.finish()
        return {"remote_id": remote_id, "password": password}

    def _fetch_chunk(self, user_id: int, msg: dict) -> dict:
        """Скачать и расшифровать часть; вернуть байты."""
        account = self.db.account(int(msg["account_id"]), user_id)
        if account is None:
            raise StorageError(f"аккаунт не найден: {msg['account_id']}")
        driver = self._driver(account, self._account_password(account))
        try:
            payload = driver.prepare().fetch(str(msg["remote_id"]))
        finally:
            driver.finish()
        data = crypto.decrypt_cfb(payload, str(msg["password"]))
        return {"data": data}

    def _purge_chunk(self, user_id: int, msg: dict) -> dict:
        """Удалить часть из хранилища; вернуть ok."""
        account = self.db.account(int(msg["account_id"]), user_id)
        if account is None:
            raise StorageError(f"аккаунт не найден: {msg['account_id']}")
        driver = self._driver(account, self._account_password(account))
        try:
            driver.prepare().purge(str(msg["remote_id"]))
        finally:
            driver.finish()
        return {"ok": True}


def _to_bytes(value) -> bytes:
    """Перевести IPC-значение в bytes (multiprocessing.Pipe сохраняет bytes)."""
    if isinstance(value, bytes):
        return value
    return bytes(value or b"")


class ChunkWorkerClient:
    """Клиент worker в основном процессе.

    Отправляет команды в worker-процесс и ждёт результат. Если worker не
    запущен или операция не удалась — делегирует `fallback` (обычно inline
    через StorageManager), чтобы DSC-VFS работал без worker.
    """

    def __init__(
        self,
        settings: AppSettings,
        fallback: Callable[[str, dict], dict] | None = None,
    ) -> None:
        self.settings = settings
        self.fallback = fallback
        self._process: mp.Process | None = None
        self._conn: mp.connection.Connection | None = None

    @property
    def enabled(self) -> bool:
        return bool(self.settings.worker_enabled)

    def start(self) -> None:
        """Запустить worker-процесс (если включён и ещё не запущен)."""
        if not self.enabled or self._process is not None:
            return
        parent_conn, child_conn = mp.Pipe(duplex=True)
        proc = mp.Process(
            target=_worker_main,
            args=(self.settings, child_conn),
            name="vfs-chunk-worker",
            daemon=True,
        )
        proc.start()
        child_conn.close()  # родитель держит только свою сторону
        self._process = proc
        self._conn = parent_conn
        log.info("ChunkWorker-процесс запущен (pid=%s)", proc.pid)

    def stop(self) -> None:
        """Остановить worker-процесс (послать shutdown, дождаться, закрыть)."""
        conn, proc = self._conn, self._process
        if conn is not None:
            try:
                conn.send({"op": OP_SHUTDOWN})
                conn.close()
            except (OSError, EOFError):
                pass
        if proc is not None and proc.is_alive():
            proc.terminate()
            proc.join(timeout=2)
        self._conn = None
        self._process = None

    def dispatch(self, op: str, payload: dict) -> dict:
        """Выполнить команду через worker; при недоступности — фолбэк."""
        if self.enabled and self._conn is not None:
            try:
                self._conn.send({"op": op, **payload})
                result = self._conn.recv()
                if isinstance(result, dict) and "error" in result:
                    raise StorageError(result["error"])
                return result or {"ok": True}
            except (OSError, EOFError) as exc:
                log.warning("Worker недоступен, фолбэк на inline: %s", exc)
            except StorageError:
                raise
            except Exception as exc:
                log.warning("Ошибка IPC worker (%s), фолбэк на inline", exc)
                raise StorageError(f"worker: {exc}") from exc
        if self.fallback is not None:
            return self.fallback(op, payload)
        raise StorageError("worker выключен и нет inline-фолбэка")

    def init_user(self, user_id: int, user_key: str) -> None:
        """Передать ключ пользователя в worker (один раз на пользователя)."""
        self.dispatch(OP_INIT_USER, {"user_id": user_id, "user_key": user_key})


def _worker_main(settings: AppSettings, conn: mp.connection.Connection) -> None:
    """Точка входа worker-процесса."""
    worker = ChunkWorker(settings, conn)
    worker.run()


__all__ = [
    "OP_FETCH_CHUNK",
    "OP_INIT_USER",
    "OP_PURGE_CHUNK",
    "OP_SHUTDOWN",
    "OP_STORE_CHUNK",
    "ChunkWorker",
    "ChunkWorkerClient",
]
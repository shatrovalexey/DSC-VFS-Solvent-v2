"""Изолированный worker-процесс: транспорт операций с частями файлов.

Worker выполняет ФиЗИЧЕСКИЙ обмен байтами с хранилищем для ОДНОЙ части —
`store_chunk`, `fetch_chunk`, `purge_chunk`. Запускается как отдельный
(`multiprocessing`) процесс со своим подключением к БД и своими настройками,
поэтому внутри него безопасно применять прокси (nginx/SDK), не затрагивая
основной процесс (БД/HTTP/SMTP).

Разделение ответственности (worker — чистый «транспорт»):
* КРИПТО-МОДЕЛЬ остаётся в основном процессе (`StorageManager`): чанк
  шифруется AES-256-CFB и пароль части (FileNode.password) генерируются там,
  где строится репликация — реплики части разделяют ОДИН зашифрованный payload
  и ОДИН пароль. Worker НЕ шифрует и НЕ расшифровывает части.
* ВТОРИЧНЫЙ процесс (`ChunkWorker`) — «руки/транспорт»: читает Account из
  своей БД, строит драйвер с переданным (уже расшифрованным) паролем аккаунта,
  сохраняет уже зашифрованный payload / отдаёт ciphertext / удаляет.
  Учёт (FileItem/FileNode), шифрование, мастер-ключ `user_key` — НЕ в worker.
* ОСНОВНОЙ процесс (`ChunkWorkerClient`) — управляет: расшифровывает пароль
  аккаунта ключом пользователя, отправляет команды по IPC
  (multiprocessing.Pipe), ждёт результат; при недоступности или ошибке worker —
  inline-фолбэк.

На команду worker отвечает одним объектом-результатом; исключения worker
сериализует как `{"error": "..."}`, чтобы основной процесс мог их корректно
пробросить.

Безопасность: `user_key` НЕ передаётся в worker вообще — основной процесс
расшифровывает пароль аккаунта и передаёт только его (вместе с командой). Так
мастер-ключ пользователя не покидает основной процесс. По Pipe `recv`/`send`
передаются только локальные процессы (на одной машине).
"""

from __future__ import annotations

import multiprocessing as mp

from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.storage.base import StorageError
from dsc_vfs_solvent.storage.factory import build_driver

log = get_logger(__name__)

# Команды, которые понимает worker.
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
        user_id = int(msg["user_id"])
        if op == OP_STORE_CHUNK:
            return self._store_chunk(user_id, msg)
        if op == OP_FETCH_CHUNK:
            return self._fetch_chunk(user_id, msg)
        if op == OP_PURGE_CHUNK:
            return self._purge_chunk(user_id, msg)
        raise StorageError(f"неизвестная команда: {op}")

    # -- утилиты ---------------------------------------------------------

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

    # -- команды ---------------------------------------------------------

    def _store_chunk(self, user_id: int, msg: dict) -> dict:
        """Сохранить уже зашифрованную часть в аккаунт; вернуть remote_id.

        Часть приходит в `payload` уже зашифрованной (AES-256-CFB) с паролем
        из основного процесса — worker ничего не шифрует и не расшифровывает
        (крипто-модель и репликация остаются в `StorageManager`).
        """
        account = self.db.account(int(msg["account_id"]), user_id)
        if account is None:
            raise StorageError(f"аккаунт не найден: {msg['account_id']}")
        payload = _to_bytes(msg["payload"])
        driver = self._driver(account, str(msg["password"]))
        try:
            remote_id = driver.prepare().store(payload)
        finally:
            driver.finish()
        return {"remote_id": remote_id}

    def _fetch_chunk(self, user_id: int, msg: dict) -> dict:
        """Скачать часть и вернуть ciphertext (НЕ расшифрованный).

        Расшифровка выполняется в основном процессе (`StorageManager`
        `_fetch_node_to_file`), чтобы worker оставался чистым транспортом и
        не имел дела с ключами частей.
        """
        account = self.db.account(int(msg["account_id"]), user_id)
        if account is None:
            raise StorageError(f"аккаунт не найден: {msg['account_id']}")
        driver = self._driver(account, str(msg["password"]))
        try:
            payload = driver.prepare().fetch(str(msg["remote_id"]))
        finally:
            driver.finish()
        return {"data": payload}

    def _purge_chunk(self, user_id: int, msg: dict) -> dict:
        """Удалить часть из хранилища; вернуть ok."""
        account = self.db.account(int(msg["account_id"]), user_id)
        if account is None:
            raise StorageError(f"аккаунт не найден: {msg['account_id']}")
        driver = self._driver(account, str(msg["password"]))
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

    Отправляет команды в worker-процесс и ждёт результат. Worker-процесс —
    ОБЯЗАТЕЛЬНАЯ служба для операций с частями файлов (всегда запускается в
    `bootstrap`). Inline-фолбэка нет: при недоступности/сбое процесса команда
    перезапускает worker и повторяется; если и после этого она не выполнена —
    бросается `StorageError`.
    """

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self._process: mp.Process | None = None
        self._conn: mp.connection.Connection | None = None

    @property
    def enabled(self) -> bool:
        """Worker всегда включён (обязателен для операций с частями)."""
        return True

    def healthy(self) -> bool:
        """Жив ли worker-процесс и открыт ли канал.

        Используется `StorageManager` для маршрутизации операций с частями
        через worker.
        """
        return (
            self._process is not None
            and self._process.is_alive()
            and self._conn is not None
        )

    def start(self) -> None:
        """Запустить worker-процесс (если ещё не запущен)."""
        if self._process is not None:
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

    def _restart(self) -> None:
        """Перезапустить worker-процесс (если он ещё не запущен повторно).

        Вызывается при падении/зависании процесса, чтобы восстановить службу
        операций с частями без перезапуска всего приложения.
        """
        self.stop()
        self.start()

    def dispatch(self, op: str, payload: dict) -> dict:
        """Выполнить команду через worker-процесс (обязателен).

        Worker — обязательная служба: inline-фолбэка нет. Если процесс не
        отвечает или падает, он перезапускается (`_restart`) и команда
        повторяется один раз. Если и после перезапуска команда не выполнилась —
        бросается `StorageError` (операция с частями не может быть выполнена
        без этой службы).
        """
        if self._conn is not None and not self.healthy():
            self._restart()
        if self._conn is None:
            raise StorageError("worker-процесс не запущен")
        try:
            self._conn.send({"op": op, **payload})
            return self._recv_ok()
        except StorageError:
            raise
        except (OSError, EOFError) as exc:
            # Канал сломан — перезапускаем и пробуем один раз.
            log.warning("Worker недоступен, перезапуск: %s", exc)
            self._restart()
            if self._conn is not None:
                try:
                    self._conn.send({"op": op, **payload})
                    return self._recv_ok()
                except StorageError:
                    raise
                except (OSError, EOFError) as exc2:
                    raise StorageError(f"worker-процесс недоступен: {exc2}") from exc2
            raise StorageError(f"worker-процесс недоступен: {exc}") from exc

    def _recv_ok(self) -> dict:
        """Прочитать ответ; вернуть dict без поля 'error'."""
        result = self._conn.recv()
        if isinstance(result, dict) and "error" in result:
            raise StorageError(result["error"])
        return result or {"ok": True}


def _worker_main(settings: AppSettings, conn: mp.connection.Connection) -> None:
    """Точка входа worker-процесса."""
    worker = ChunkWorker(settings, conn)
    worker.run()


__all__ = [
    "OP_FETCH_CHUNK",
    "OP_PURGE_CHUNK",
    "OP_SHUTDOWN",
    "OP_STORE_CHUNK",
    "ChunkWorker",
    "ChunkWorkerClient",
]
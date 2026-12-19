"""Изолированный key-ring-процесс: хранитель ключей пользователей.

Выносит из основного процесса владение секретами:

* секретный RSA-ключ сервера (rsa_private_pem) держит ТОЛЬКО key-ring
  (в отдельном процессе) и сам RSA-расшифровывает `user_key` из `X-VFS-Key`;
* расшифрованный `user_key` НЕ возвращается наружу и НЕ покидает key-ring —
  хранится в памяти (кэш, TTL) внутри процесса;
* по запросу основной процесс получает лишь РЕЗУЛЬТАТ: расшифрованный пароль
  аккаунта (draver нужен пароль, а не ключ). Так мастер-ключ пользователя
  не виден ни основному процессу, ни chunk-worker'у.

Модель соответствует варианту B в worker: наружу идёт пароль аккаунта, а не
`user_key`. Механизм IPC — `multiprocessing.Pipe` (как в `storage/worker.py`),
синхронный запрос-ответ.

Команды:
  receive_key  -- расшифровать user_key из wrapped_b64 и запомнить (user_id)
  decrypt_account -- вернуть расшифрованный пароль аккаунта (user_id+account_id)
  has_key      -- есть ли актуальный ключ для user_id
  drop         -- забыть ключ пользователя (например, при выходе)
  shutdown     -- остановить процесс
"""

from __future__ import annotations

import multiprocessing as mp

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.keyring import UserKeyError, UserKeyStore
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.settings import AppSettings

log = get_logger(__name__)

OP_RECEIVE_KEY = "receive_key"
OP_DECRYPT_ACCOUNT = "decrypt_account"
OP_HAS_KEY = "has_key"
OP_DROP = "drop"
OP_SHUTDOWN = "shutdown"


class KeyRingServer:
    """Key-ring-процесс: RSA-расшифровка и хранение user_key + расшифровка паролей."""

    def __init__(
        self, settings: AppSettings, conn: mp.connection.Connection
    ) -> None:
        self.settings = settings
        self.conn = conn
        settings.ensure_rsa_keys()
        # Хранитель ключей: RSA-приватный ключ + кэш user_id -> user_key (TTL).
        self.store = UserKeyStore(
            private_key_pem=settings.rsa_private_pem,
            public_key_pem=settings.rsa_public_pem,
        )
        # Своё подключение к БД (для чтения password_cipher аккаунтов).
        self.db = Database(settings.database_url())
        self._running = True

    def run(self) -> None:
        """Цикл приёма команд."""
        log.info("Key-ring-процесс запущен")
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
        log.info("Key-ring-процесс остановлен")

    def _dispatch(self, op: str, msg: dict) -> dict:
        user_id = int(msg["user_id"])
        if op == OP_RECEIVE_KEY:
            self.store.receive(user_id, str(msg["wrapped_b64"]))
            return {"ok": True}
        if op == OP_HAS_KEY:
            return {"has_key": self.store.get(user_id) is not None}
        if op == OP_DROP:
            self.store.drop(user_id)
            return {"ok": True}
        if op == OP_DECRYPT_ACCOUNT:
            return self._decrypt_account(user_id, int(msg["account_id"]))
        raise UserKeyError(f"неизвестная команда: {op}")

    def _decrypt_account(self, user_id: int, account_id: int) -> dict:
        """Расшифровать пароль аккаунта ключом пользователя (ключ не выдаётся)."""
        user_key = self.store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        account = self.db.account(account_id, user_id)
        if account is None:
            raise UserKeyError(f"аккаунт не найден: {account_id}")
        if not account.password_cipher:
            return {"password": ""}
        password = crypto.decrypt_account_password(account.password_cipher, user_key)
        return {"password": password}


def _keyring_main(
    settings: AppSettings, conn: mp.connection.Connection
) -> None:
    """Точка входа key-ring-процесса."""
    KeyRingServer(settings, conn).run()


class KeyRingClient:
    """Клиент key-ring в основном процессе.

    Отправляет команды в key-ring-процесс и ждёт результат. `user_key` сюда
    не хранится — key-ring не возвращает его наружу. При недоступности
    key-ring бросает `UserKeyError` (без ключа расшифровать пароли нельзя).
    """

    def __init__(self, settings: AppSettings) -> None:
        self.settings = settings
        self._process: mp.Process | None = None
        self._conn: mp.connection.Connection | None = None

    @property
    def enabled(self) -> bool:
        return bool(self.settings.keyring_enabled)

    def start(self) -> None:
        """Запустить key-ring-процесс (если включён и ещё не запущен)."""
        if not self.enabled or self._process is not None:
            return
        parent_conn, child_conn = mp.Pipe(duplex=True)
        proc = mp.Process(
            target=_keyring_main,
            args=(self.settings, child_conn),
            name="vfs-keyring",
            daemon=True,
        )
        proc.start()
        child_conn.close()
        self._process = proc
        self._conn = parent_conn
        log.info("Key-ring-процесс запущен (pid=%s)", proc.pid)

    def stop(self) -> None:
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

    def _dispatch(self, op: str, payload: dict) -> dict:
        if self.enabled and self._conn is not None:
            try:
                self._conn.send({"op": op, **payload})
                result = self._conn.recv()
                if isinstance(result, dict) and "error" in result:
                    raise UserKeyError(result["error"])
                return result or {"ok": True}
            except UserKeyError:
                raise
            except (OSError, EOFError) as exc:
                raise UserKeyError(f"key-ring недоступен: {exc}") from exc
        raise UserKeyError("key-ring выключен")

    def receive_key(self, user_id: int, wrapped_b64: str) -> None:
        """Отправить зашифрованный user_key (X-VFS-Key) в key-ring."""
        self._dispatch(OP_RECEIVE_KEY, {"user_id": user_id,
                                        "wrapped_b64": wrapped_b64})

    def has_key(self, user_id: int) -> bool:
        return bool(self._dispatch(OP_HAS_KEY, {"user_id": user_id}).get("has_key"))

    def decrypt_account_password(self, user_id: int, account_id: int) -> str:
        return str(
            self._dispatch(OP_DECRYPT_ACCOUNT, {"user_id": user_id,
                                                "account_id": account_id}).get("password", "")
        )

    def drop(self, user_id: int) -> None:
        self._dispatch(OP_DROP, {"user_id": user_id})


__all__ = [
    "OP_DECRYPT_ACCOUNT",
    "OP_DROP",
    "OP_HAS_KEY",
    "OP_RECEIVE_KEY",
    "OP_SHUTDOWN",
    "KeyRingClient",
    "KeyRingServer",
]
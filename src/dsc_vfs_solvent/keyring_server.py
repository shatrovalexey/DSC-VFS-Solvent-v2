"""Изолированный key-ring-процесс: хранитель ключей пользователей.

Выносит из основного процесса владение секретами:

* секретный RSA-ключ сервера (rsa_private_pem) держит ТОЛЬКО key-ring
  (в отдельном процессе) и сам RSA-расшифровывает `user_key` из `X-VFS-Key`;
* расшифрованный `user_key` НЕ возвращается наружу и НЕ покидает key-ring —
  хранится в памяти внутри процесса до явного `drop`;
* по запросу основной процесс получает лишь РЕЗУЛЬТАТ: расшифрованный пароль
  аккаунта или готовый шифротекст (пароль аккаунта / key_cipher). Так мастер-ключ
  пользователя не виден ни основному процессу, ни chunk-worker'у.

Полная изоляция: ВСЕ крипто-операции, которым нужен открытый `user_key`
(шифрование/расшифровка паролей аккаунтов, оборачивание ключа паролем,
генерация, перешифровка), выполняются здесь. Наружу идёт только то, что нужно
записать в БД/драйверу: пароль аккаунта либо готовый cipher.

Модель соответствует варианту B в worker. Механизм IPC — `multiprocessing.Pipe`
(как в `storage/worker.py`), синхронный запрос-ответ.

Команды:
  receive_key        -- RSA-расшифровать user_key из wrapped_b64 и запомнить (user_id)
  decrypt_account    -- вернуть расшифрованный пароль аккаунта (user_id+account_id)
  encrypt_account    -- зашифровать пароль аккаунта ключом пользователя
  decrypt_cipher     -- расшифровать произвольный cipher_пароль_аккаунта ключом пользователя
  wrap_key           -- обернуть ключ пользователя паролем (KEK) -> key_cipher
  unwrap_store       -- развернуть user_key из key_cipher паролем и запомнить
  generate           -- сгенерировать user_key, обернуть паролем (регистрация)
  bind_user          -- перенести «висящий» сгенерированный ключ на реальный user_id
  set_from_master    -- восстановить user_key из key_cipher серверным master-key (mTLS)
  rewrap_from_old    -- сменить пароль: развернуть старый key_cipher, обернуть новым
  reset_key          -- сброс пароля: новый ключ + перешифровка паролей аккаунтов
  has_key            -- есть ли актуальный ключ для user_id
  drop               -- забыть ключ пользователя
  shutdown           -- остановить процесс
"""

from __future__ import annotations

import multiprocessing as mp
import secrets

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.keyring import UserKeyError, UserKeyStore
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.settings import AppSettings

log = get_logger(__name__)

OP_RECEIVE_KEY = "receive_key"
OP_REGISTER_PREPARE = "register_prepare"
OP_DECRYPT_ACCOUNT = "decrypt_account"
OP_ENCRYPT_ACCOUNT = "encrypt_account"
OP_DECRYPT_CIPHER = "decrypt_cipher"
OP_WRAP_KEY = "wrap_key"
OP_UNWRAP_STORE = "unwrap_store"
OP_GENERATE = "generate"
OP_BIND_USER = "bind_user"
OP_SET_FROM_MASTER = "set_from_master"
OP_REWRAP_FROM_OLD = "rewrap_from_old"
OP_RESET_KEY = "reset_key"
OP_EXPORT_RAW = "export_raw"
OP_HAS_KEY = "has_key"
OP_DROP = "drop"
OP_PING = "ping"
OP_SHUTDOWN = "shutdown"

# Таймауты IPC (секунды): готовность к старте (handshake) и ожидание ответа
# на запрос. Слишком долгий ответ считается зависанием процесса.
KEYRING_START_TIMEOUT = 10.0
KEYRING_RECV_TIMEOUT = 15.0


class KeyRingServer:
    """Key-ring-процесс: RSA-расшифровка и хранение user_key + все крипто-операции."""

    def __init__(
        self, settings: AppSettings, conn: mp.connection.Connection
    ) -> None:
        self.settings = settings
        self.conn = conn
        settings.ensure_rsa_keys()
        # Хранитель ключей: RSA-приватный ключ + кэш user_id -> user_key.
        self.store = UserKeyStore(
            private_key_pem=settings.rsa_private_pem,
            public_key_pem=settings.rsa_public_pem,
        )
        # «Висящие» сгенерированные ключи для регистрации (до создания user_id).
        self._pending: dict[str, str] = {}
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
                if op == OP_PING:
                    # Handshake: сервер готов после инициализации БД/RSA.
                    self.conn.send({"ok": True})
                    continue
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

    def _require_key(self, user_id: int) -> str:
        user_key = self.store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        return user_key

    def _dispatch(self, op: str, msg: dict) -> dict:
        if op == OP_GENERATE:
            return self._generate(str(msg["password"]))
        if op == OP_REGISTER_PREPARE:
            return self._register_prepare(
                str(msg["wrapped_b64"]), str(msg["password"])
            )
        if op == OP_BIND_USER:
            self._bind_user(str(msg["pending_token"]), int(msg["user_id"]))
            return {"ok": True}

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
        if op == OP_ENCRYPT_ACCOUNT:
            return {"password_cipher": crypto.encrypt_account_password(
                str(msg["plain"]), self._require_key(user_id))}
        if op == OP_DECRYPT_CIPHER:
            return {"password": crypto.decrypt_account_password(
                str(msg["cipher_b64"]), self._require_key(user_id))}
        if op == OP_WRAP_KEY:
            return {"key_cipher": crypto.wrap_user_key(
                self._require_key(user_id), str(msg["password"]))}
        if op == OP_UNWRAP_STORE:
            return self._unwrap_store(user_id, str(msg["key_cipher"]), str(msg["password"]))
        if op == OP_SET_FROM_MASTER:
            return self._set_from_master(user_id, str(msg["key_cipher"]), str(msg["master_key"]))
        if op == OP_REWRAP_FROM_OLD:
            return self._rewrap_from_old(
                user_id, str(msg["old_key_cipher"]), str(msg["old_password"]),
                str(msg["new_password"]))
        if op == OP_RESET_KEY:
            return self._reset_key(user_id, str(msg["new_password"]))
        if op == OP_EXPORT_RAW:
            # ЕДИНСТВЕННОЕ исключение: выдать открытый ключ для встраивания
            # в клиентский сертификат (mTLS). Ключ немедленно упаковывается
            # в .p12 и уходит ВЛАДЕЛЬЦУ, в основном процессе не остаётся.
            return {"user_key": self._require_key(user_id)}
        raise UserKeyError(f"неизвестная команда: {op}")

    def _generate(self, password: str) -> dict:
        """Сгенерировать новый user_key, обернуть паролем; вернуть key_cipher + токен.

        До создания записи пользователя (в БД ещё нет user_id) ключ держится
        в `_pending` по случайному токену; привязка к user_id — через bind_user.
        """
        user_key = crypto.generate_user_key()
        pending_token = secrets.token_urlsafe(24)
        self._pending[pending_token] = user_key
        key_cipher = crypto.wrap_user_key(user_key, password)
        return {"pending_token": pending_token, "key_cipher": key_cipher}

    def _register_prepare(self, wrapped_b64: str, password: str) -> dict:
        """Регистрация с клиентским ключом: RSA-расшифровать, обернуть паролем.

        В `_pending` по токену сохраняется «сырой» расшифрованный ключ, чтобы
        после создания записи пользователя перенести его на user_id (bind_user).
        """
        user_key = self.store.decrypt(wrapped_b64)
        pending_token = secrets.token_urlsafe(24)
        self._pending[pending_token] = user_key
        key_cipher = crypto.wrap_user_key(user_key, password)
        return {"pending_token": pending_token, "key_cipher": key_cipher}

    def _bind_user(self, pending_token: str, user_id: int) -> None:
        """Перенести «висящий» сгенерированный ключ в стору под user_id."""
        user_key = self._pending.pop(pending_token, None)
        if not user_key:
            raise UserKeyError("неизвестный токен генерации ключа")
        self.store.set(user_id, user_key)

    def _unwrap_store(self, user_id: int, key_cipher: str, password: str) -> dict:
        """Развернуть user_key из key_cipher паролем и запомнить (WebDAV Basic)."""
        user_key = crypto.unwrap_user_key(key_cipher, password)
        self.store.set(user_id, user_key)
        return {"ok": True}

    def _set_from_master(self, user_id: int, key_cipher: str, master_key: str) -> dict:
        """Восстановить user_key серверным мастер-ключом и запомнить (mTLS)."""
        user_key = crypto.decrypt_node_password(key_cipher, master_key)
        self.store.set(user_id, user_key)
        return {"ok": True}

    def _rewrap_from_old(
        self, user_id: int, old_key_cipher: str, old_password: str, new_password: str
    ) -> dict:
        """Смена пароля: развернуть ключ старым паролем, обернуть новым."""
        user_key = crypto.unwrap_user_key(old_key_cipher, old_password)
        self.store.set(user_id, user_key)
        return {"key_cipher": crypto.wrap_user_key(user_key, new_password)}

    def _reset_key(self, user_id: int, new_password: str) -> dict:
        """Сброс пароля: новый ключ + перешифровка паролей аккаунтов + key_cipher.

        Новые пароли аккаунтов шифруются новым ключом. Старый ключ, если он ещё
        есть в сторе, используется для расшифровки; если истёк/нет — перешифровка
        невозможна, и пароли аккаунтов клиент введёт заново.
        """
        new_user_key = crypto.generate_user_key()
        old_user_key = self.store.get(user_id)
        if old_user_key:
            self._reencrypt_passwords(user_id, old_user_key, new_user_key)
        self.store.set(user_id, new_user_key)
        return {"key_cipher": crypto.wrap_user_key(new_user_key, new_password)}

    def _decrypt_account(self, user_id: int, account_id: int) -> dict:
        """Расшифровать пароль аккаунта ключом пользователя (ключ не выдаётся)."""
        user_key = self._require_key(user_id)
        account = self.db.repos.accounts.get(account_id, user_id)
        if account is None:
            raise UserKeyError(f"аккаунт не найден: {account_id}")
        if not account.password_cipher:
            return {"password": ""}
        password = crypto.decrypt_account_password(account.password_cipher, user_key)
        return {"password": password}

    def _reencrypt_passwords(self, user_id: int, old_key: str, new_key: str) -> int:
        """Перешифровать пароли всех аккаунтов пользователя новым ключом."""
        accounts = self.db.repos.accounts.list(user_id)
        reencrypted = 0
        with self.db.session() as session:
            from dsc_vfs_solvent.models import Account

            for account in accounts:
                if not account.password_cipher:
                    continue
                try:
                    plain = crypto.decrypt_account_password(account.password_cipher, old_key)
                except Exception:  # noqa: BLE001
                    log.warning(
                        "Не удалось расшифровать пароль аккаунта id=%s при перешифровке",
                        account.id,
                    )
                    continue
                db_account = session.get(Account, account.id)
                if db_account is None:
                    continue
                db_account.password_cipher = crypto.encrypt_account_password(plain, new_key)
                reencrypted += 1
        return reencrypted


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
        # Прошёл ли handshake: процесс поднялся и готов принимать команды.
        self._ready = False

    @property
    def enabled(self) -> bool:
        return bool(self.settings.keyring_enabled)

    def start(self) -> None:
        """Запустить key-ring-процесс (если включён и ещё не запущен).

        После запуска процесса выполняется handshake (OP_PING): ожидание
        готовности до `KEYRING_START_TIMEOUT`. Если процесс не поднялся за это
        время — считается недоступным (`healthy() == False`), и операции через
        IPC временно невозможны (до повторного `start`/`_restart`).
        """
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
        try:
            self._handshake()
        except UserKeyError as exc:
            # Не готов к приёму команд: помечаем недоступным, не бросаем наружу
            # (вызывающий bootstrap не должен падать из-за keyring).
            log.error("Key-ring не ответил на handshake: %s", exc)
            self._ready = False

    def _handshake(self) -> None:
        """Дождаться готовности процесса (OP_PING), выставить `_ready`."""
        if not self.enabled or self._conn is None:
            self._ready = False
            return
        self._conn.send({"op": OP_PING})
        if not self._conn.poll(KEYRING_START_TIMEOUT):
            self._ready = False
            raise UserKeyError("таймаут ожидания готовности key-ring")
        result = self._conn.recv()
        if isinstance(result, dict) and "error" in result:
            self._ready = False
            raise UserKeyError(result["error"])
        self._ready = True

    def healthy(self) -> bool:
        """Жив ли процесс и прошёл ли handshake (готов принимать команды)."""
        return (
            self.enabled
            and self._ready
            and self._process is not None
            and self._process.is_alive()
        )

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
        self._ready = False

    def _restart(self) -> None:
        """Перезапустить key-ring-процесс (если включён).

        Вызывается при падении/зависании процесса, чтобы восстановить
        работоспособность без перезапуска всего приложения.
        """
        if self.enabled:
            self.stop()
            self.start()

    def _dispatch(self, op: str, payload: dict) -> dict:
        """Отправить команду и вернуть результат; при сбое — авто-перезапуск.

        Если процесс недоступен/завис — один раз перезапускается и повторяет
        запрос. Если и после перезапуска команда не выполнилась — бросается
        `UserKeyError`.
        """
        if not self.enabled:
            raise UserKeyError("key-ring выключен")
        if self._conn is not None and self._process is not None and not self.healthy():
            self._restart()
        if self._conn is None:
            raise UserKeyError("key-ring не запущен")
        try:
            self._conn.send({"op": op, **payload})
            return self._recv_ok()
        except UserKeyError:
            raise
        except (OSError, EOFError) as exc:
            # Канал сломан — пробуем перезапустить один раз.
            self._restart()
            if self._conn is not None:
                try:
                    self._conn.send({"op": op, **payload})
                    return self._recv_ok()
                except UserKeyError:
                    raise
                except (OSError, EOFError) as exc2:
                    raise UserKeyError(f"key-ring недоступен: {exc2}") from exc2
            raise UserKeyError(f"key-ring недоступен: {exc}") from exc

    def _recv_ok(self) -> dict:
        """Прочитать ответ с таймаутом; вернуть dict без поля 'error'."""
        if not self._conn.poll(KEYRING_RECV_TIMEOUT):
            raise UserKeyError("key-ring не отвечает (таймаут)")
        result = self._conn.recv()
        if isinstance(result, dict) and "error" in result:
            raise UserKeyError(result["error"])
        return result or {"ok": True}

    def receive_key(self, user_id: int, wrapped_b64: str) -> None:
        """Отправить зашифрованный user_key (X-VFS-Key) в key-ring."""
        self._dispatch(OP_RECEIVE_KEY, {"user_id": user_id, "wrapped_b64": wrapped_b64})

    def has_key(self, user_id: int) -> bool:
        return bool(self._dispatch(OP_HAS_KEY, {"user_id": user_id}).get("has_key"))

    def decrypt_account_password(self, user_id: int, account_id: int) -> str:
        return str(self._dispatch(
            OP_DECRYPT_ACCOUNT, {"user_id": user_id, "account_id": account_id}
        ).get("password", ""))

    def encrypt_account_password(self, user_id: int, plain: str) -> str:
        return str(self._dispatch(
            OP_ENCRYPT_ACCOUNT, {"user_id": user_id, "plain": plain}
        ).get("password_cipher"))

    def decrypt_cipher(self, user_id: int, cipher_b64: str) -> str:
        return str(self._dispatch(
            OP_DECRYPT_CIPHER, {"user_id": user_id, "cipher_b64": cipher_b64}
        ).get("password", ""))

    def wrap_key(self, user_id: int, password: str) -> str:
        return str(self._dispatch(
            OP_WRAP_KEY, {"user_id": user_id, "password": password}
        ).get("key_cipher"))

    def unwrap_store(self, user_id: int, key_cipher: str, password: str) -> None:
        self._dispatch(OP_UNWRAP_STORE, {
            "user_id": user_id, "key_cipher": key_cipher, "password": password,
        })

    def generate_key(self, password: str) -> tuple[str, str]:
        """Сгенерировать ключ; вернуть (pending_token, key_cipher)."""
        result = self._dispatch(OP_GENERATE, {"password": password})
        return str(result["pending_token"]), str(result["key_cipher"])

    def register_prepare(self, wrapped_b64: str, password: str) -> tuple[str, str]:
        """Подготовить клиентский ключ при регистрации; вернуть (token, key_cipher)."""
        result = self._dispatch(OP_REGISTER_PREPARE, {
            "wrapped_b64": wrapped_b64, "password": password,
        })
        return str(result["pending_token"]), str(result["key_cipher"])

    def bind_user(self, pending_token: str, user_id: int) -> None:
        self._dispatch(OP_BIND_USER, {"pending_token": pending_token, "user_id": user_id})

    def set_from_master(self, user_id: int, key_cipher: str, master_key: str) -> None:
        self._dispatch(OP_SET_FROM_MASTER, {
            "user_id": user_id, "key_cipher": key_cipher, "master_key": master_key,
        })

    def rewrap_from_old(
        self, user_id: int, old_key_cipher: str, old_password: str, new_password: str
    ) -> str:
        return str(self._dispatch(OP_REWRAP_FROM_OLD, {
            "user_id": user_id, "old_key_cipher": old_key_cipher,
            "old_password": old_password, "new_password": new_password,
        }).get("key_cipher"))

    def reset_key(self, user_id: int, new_password: str) -> str:
        return str(self._dispatch(
            OP_RESET_KEY, {"user_id": user_id, "new_password": new_password}
        ).get("key_cipher"))

    def export_raw(self, user_id: int) -> str:
        """ЕДИНСТВЕННОЕ исключение: вернуть открытый ключ для PKCS#12 клиента."""
        return str(self._dispatch(OP_EXPORT_RAW, {"user_id": user_id}).get("user_key"))

    def drop(self, user_id: int) -> None:
        self._dispatch(OP_DROP, {"user_id": user_id})


__all__ = [
    "OP_BIND_USER",
    "OP_DECRYPT_ACCOUNT",
    "OP_DECRYPT_CIPHER",
    "OP_DROP",
    "OP_ENCRYPT_ACCOUNT",
    "OP_EXPORT_RAW",
    "OP_GENERATE",
    "OP_HAS_KEY",
    "OP_PING",
    "OP_RECEIVE_KEY",
    "OP_RESET_KEY",
    "OP_REWRAP_FROM_OLD",
    "OP_SET_FROM_MASTER",
    "OP_SHUTDOWN",
    "OP_UNWRAP_STORE",
    "OP_WRAP_KEY",
    "KeyRingClient",
    "KeyRingServer",
]
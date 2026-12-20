"""Приём и временное хранение ключей пользователей на сервере.

Ключ пользователя (user_key) используется для расшифровки паролей
FTP/FTPS/SFTP/IMAP-аккаунтов. Ключ передаётся клиентом в заголовке
`X-VFS-Key` в виде RSA-OAEP-шифротекста открытым ключом сервера.

Сервер:
* расшифровывает ключ закрытым RSA-ключом;
* НЕ сохраняет его в БД — держит только в памяти (кэш, TTL 15 минут);
* использует для операций с аккаунтами в рамках текущего пользователя.
"""

from __future__ import annotations

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.log import get_logger

log = get_logger(__name__)


class UserKeyError(RuntimeError):
    """Ошибка приёма/использования ключа пользователя."""


class UserKeyStore:
    """Кэш ключей пользователей (в памяти key-ring-процесса).

    Ключ хранится до явного `drop` (выход, смена/сброс пароля, бан) или
    перезапуска key-ring. TTL не используется: фоновые долгие загрузки файлов
    могут обращаться к расшифровке паролей аккаунтов дольше 15 минут, поэтому
    ключ должен быть доступен в течение всей сессии пользователя.
    """

    def __init__(self, private_key_pem: str, public_key_pem: str) -> None:
        self._private_key_pem = private_key_pem
        self._public_key_pem = public_key_pem
        self._keys: dict[int, str] = {}

    @property
    def public_key_pem(self) -> str:
        return self._public_key_pem

    def receive(self, user_id: int, wrapped_b64: str) -> None:
        """Принять зашифрованный ключ, расшифровать и закэшировать."""
        user_key = self.decrypt(wrapped_b64)
        if not user_key:
            raise UserKeyError("Пустой ключ пользователя")
        self.set(user_id, user_key)

    def set(self, user_id: int, user_key: str) -> None:
        """Прямо закэшировать известный ключ пользователя (без обёртки).

        Используется, когда сервер уже получил ключ другим способом
        (например, развернул его из `key_cipher` паролем при WebDAV-входе),
        чтобы остальные подсистемы видели актуальный ключ.
        """
        if not user_key:
            raise UserKeyError("Пустой ключ пользователя")
        self._keys[user_id] = user_key
        log.info("Ключ пользователя id=%s установлен напрямую", user_id)

    def decrypt(self, wrapped_b64: str) -> str:
        """Расшифровать переданный ключ закрытым ключом сервера."""
        try:
            raw = crypto.rsa_decrypt(wrapped_b64, self._private_key_pem)
            return raw.decode("utf-8")
        except Exception as exc:
            raise UserKeyError("Не удалось расшифровать ключ пользователя") from exc

    def get(self, user_id: int) -> str | None:
        """Вернуть актуальный ключ пользователя или None."""
        return self._keys.get(user_id)

    def drop(self, user_id: int) -> None:
        """Забыть ключ пользователя (например, при выходе)."""
        self._keys.pop(user_id, None)

    def clear(self) -> None:
        self._keys.clear()
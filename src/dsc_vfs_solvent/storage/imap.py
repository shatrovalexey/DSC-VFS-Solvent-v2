"""Драйвер IMAP4-хранилища.

Убрана зависимость от Tkinter (tkinter.messagebox), которая была в старом
коде; ошибки теперь пробрасываются через StorageError.
"""

from __future__ import annotations

import binascii
import email
import imaplib

from dsc_vfs_solvent.storage.base import DEFAULT_ACCOUNT_PATH, StorageDriver, StorageError


class IMAPDriver(StorageDriver):
    @property
    def mailbox(self) -> str:
        """Папка ящика для хранения частей (account.path или `_vfs`)."""
        return self.account.path or DEFAULT_ACCOUNT_PATH

    def _set_sock_timeout(self, seconds: int | None) -> None:
        """Установить таймаут сокета IMAP-соединения."""
        try:
            sock = self.connection.sock
            if sock is not None:
                sock.settimeout(seconds)
        except (imaplib.IMAP4.error, OSError):
            pass

    def _connect(self) -> None:
        self.connection = None
        try:
            conn = imaplib.IMAP4_SSL(
                host=self.account.host,
                port=self.account.port or 993,
            )
            self.connection = conn
            try:
                self._set_sock_timeout(self.timeout_connect or 60)
                conn.login(self.account.login, self.password)
                mailbox = self.mailbox
                try:
                    conn.create(mailbox)
                except imaplib.IMAP4.error:
                    pass
                conn.select(mailbox)
            except BaseException:
                # Неудачный логин/select не должен оставлять полу-открытое
                # соединение (это и «утечка» на сервере, и лишний слот под
                # rate-limit Яндекса при повторных входах).
                self.connection = None
                try:
                    conn.shutdown()
                except (imaplib.IMAP4.error, OSError):
                    pass
                raise
        except (imaplib.IMAP4.error, OSError) as exc:
            raise StorageError(f"IMAP: не удалось подключиться: {exc}") from exc

    def _is_connected(self) -> bool:
        """Проверить соединение командой NOOP."""
        try:
            status, _ = self.connection.noop()
            return status == "OK"
        except (imaplib.IMAP4.error, OSError):
            return False

    def _do_store(self, message: bytes) -> str:
        try:
            self._set_sock_timeout(self.timeout_op or 60)
            hex_data = binascii.b2a_hex(message).decode("ascii")
            msg = email.message.Message()
            msg.set_payload(hex_data)
            payload = msg.as_string().encode("utf-8")
            status, data = self.connection.append(
                mailbox=self.mailbox,
                message=payload,
                flags=None,
                date_time=None,
            )
            if status != "OK":
                raise StorageError(f"IMAP: append вернул {status!r}")
            response = data[0].split()
            uid = response[2].rstrip(b"]").decode("ascii")
            return uid
        except (imaplib.IMAP4.error, OSError) as exc:
            raise StorageError(f"IMAP: ошибка сохранения: {exc}") from exc

    def _do_fetch(self, remote_id: str) -> bytes:
        try:
            self._set_sock_timeout(self.timeout_op or 60)
            status, data = self.connection.uid("FETCH", remote_id, "(RFC822)")
            if status != "OK":
                raise StorageError(f"IMAP: FETCH вернул {status!r}")
            # Если письмо не найдено (уже удалено/не существует), imaplib
            # возвращает OK с пустым списком ([None]). Такое же падение из
            # `data[0][1]` выглядело бы как TypeError/IndexError, а не как
            # понятная ошибка хранилища.
            if not data or not isinstance(data[0], (tuple, list)) or len(data[0]) < 2:
                raise StorageError(f"IMAP: письмо {remote_id} не найдено")
            msg = email.message_from_bytes(data[0][1])
            hex_data = msg.get_payload().rstrip()
            return binascii.a2b_hex(hex_data)
        except (imaplib.IMAP4.error, OSError) as exc:
            raise StorageError(f"IMAP: ошибка чтения: {exc}") from exc

    def _do_purge(self, remote_id: str) -> bool:
        try:
            self._set_sock_timeout(self.timeout_op or 60)
            self.connection.uid("STORE", remote_id, "+FLAGS", r"(\Deleted)")
            status, _ = self.connection.expunge()
            if status != "OK":
                raise StorageError(f"IMAP: expunge вернул {status!r}")
            return True
        except (imaplib.IMAP4.error, OSError) as exc:
            raise StorageError(f"IMAP: ошибка удаления: {exc}") from exc

    def finish(self) -> None:
        try:
            self.connection.logout()
        except (imaplib.IMAP4.error, OSError):
            pass
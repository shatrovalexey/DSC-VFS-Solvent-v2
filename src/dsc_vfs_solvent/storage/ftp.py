"""Драйвер FTP-хранилища.

Исправлена работа с бинарными данными: вместо io.StringIO (как в старой
версии) используется io.BytesIO, что корректно для произвольных байтов.
"""

from __future__ import annotations

import ftplib
import io

from dsc_vfs_solvent.storage.base import DEFAULT_ACCOUNT_PATH, StorageDriver, StorageError


class _STOUFTP(ftplib.FTP):
    """FTP-клиент, запоминающий первичный ответ команды STOU.

    vsftpd (и некоторые другие серверы) при STOU отдают имя созданного файла
    в первичном ответе пересылки (например '150 FILE: STOU.9'), а не в
    финальном '226 Transfer complete.'. `ftplib` парсит первичный ответ в
    `ntransfercmd`, поэтому подкласс перехватывает `getresp` и сохраняет
    последнюю строку, из которой потом извлекается имя файла.
    """

    def __init__(self, conn: ftplib.FTP) -> None:
        # Делегируем низкоуровневый интерфейс внешнему соединению: переносим
        # атрибуты/состояние сокета, чтобы все методы FTP работали поверх него.
        self.__dict__.update(conn.__dict__)
        self.last_primary: str = ""
        # Поле сокета управления (conn.sock) и файл ответов уже установлены.

    def getresp(self) -> str:
        """Перехват ответа: сохраняем строки, содержащие имя файла (150)."""
        resp = super().getresp()
        if resp and resp.startswith("150") and "FILE" in resp.upper():
            self.last_primary = resp
        return resp

    @property
    def last_stou_name(self) -> str:
        """Имя файла из первичного ответа STOU или пустая строка."""
        if not self.last_primary:
            return ""
        return self.last_primary.split(":")[-1].strip().split()[-1] if ":" in self.last_primary else self.last_primary.split()[-1]


class FTPDriver(StorageDriver):
    def _connect(self) -> None:
        try:
            self.connection = ftplib.FTP()
            self.connection.connect(
                host=self.account.host,
                port=self.account.port or 21,
                timeout=(self.timeout_connect or 30),
            )
            self.connection.login(
                user=self.account.login,
                passwd=self.password,
            )
            target = self.account.path or DEFAULT_ACCOUNT_PATH
            try:
                self.connection.mkd(target)
            except ftplib.error_perm:
                pass
            self.connection.cwd(target)
        except (ftplib.all_errors, OSError) as exc:
            raise StorageError(f"FTP: не удалось подключиться: {exc}") from exc

    def _is_connected(self) -> bool:
        """Проверить управляющее соединение командой NOOP."""
        try:
            self.connection.voidcmd("NOOP")
            return True
        except (ftplib.all_errors, OSError):
            return False

    def _set_op_timeout(self) -> None:
        try:
            self.connection.sock.settimeout(self.timeout_op or 60)
        except (ftplib.all_errors, OSError, AttributeError):
            pass

    def _do_store(self, message: bytes) -> str:
        try:
            self._set_op_timeout()
            fh = io.BytesIO(message)
            # STOU — сохранить с уникальным именем. Имя файла сервер отдаёт в
            # ПЕРВИЧНОМ ответе пересылки (например '150 FILE: STOU.9'), в то
            # время как финальный ответ (226 Transfer complete.) имени не
            # содержит. Поэтому имя берём из 150-строки (через ftplib, который
            # парсит первичный ответ в ntransfercmd) — используем подкласс,
            # сохраняющий последний первичный ответ.
            connection = _STOUFTP(self.connection)
            fh.seek(0)
            connection.storbinary("STOU", fh, blocksize=self.chunk_size)
            fh.close()
            name = connection.last_stou_name
            if not name:
                raise StorageError("FTP: сервер не вернул имя файла по STOU")
            return name
        except (ftplib.all_errors, OSError) as exc:
            raise StorageError(f"FTP: ошибка сохранения: {exc}") from exc

    def _do_fetch(self, remote_id: str) -> bytes:
        try:
            self._set_op_timeout()
            fh = io.BytesIO()
            self.connection.retrbinary(
                f"RETR {remote_id}", fh.write, blocksize=self.chunk_size
            )
            return fh.getvalue()
        except (ftplib.all_errors, OSError) as exc:
            raise StorageError(f"FTP: ошибка чтения: {exc}") from exc

    def _do_purge(self, remote_id: str) -> bool:
        try:
            self._set_op_timeout()
            self.connection.delete(remote_id)
            return True
        except (ftplib.all_errors, OSError) as exc:
            raise StorageError(f"FTP: ошибка удаления: {exc}") from exc

    def finish(self) -> None:
        try:
            self.connection.quit()
        except (ftplib.all_errors, OSError):
            pass
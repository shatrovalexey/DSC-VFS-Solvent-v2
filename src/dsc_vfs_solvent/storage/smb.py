"""Драйвер SMB-хранилища (Windows-шара / SMB/CIFS).

Хранит части файлов как отдельные файлы в общей сетевой папке (SMB share)
через библиотеку `smbprotocol` (высокоуровневый модуль `smbclient`, стиль os).

Идентификация в `Account`:
* `host` — адрес SMB-сервера (IP или имя);
* `port` — порт SMB (по умолчанию 445);
* `login` — имя пользователя для доступа к шаре;
* `password` — пароль пользователя;
* `path` — имя общего ресурса (share), например `shared`, `C$` или `data`.
  Части файлов кладутся в рабочую папку `_vfs` внутри этого ресурса
  (см. `DEFAULT_ACCOUNT_PATH`), как в остальных файловых драйверах.

Пути в `smbclient` задаются в формате UNC: `\\\\server\\share\\folder\\file`
(принимаются и `//server/share/...`). Соединение регистрируется один раз
через `smbclient.register_session` и кэшируется на время жизни драйвера.
"""

from __future__ import annotations

import smbclient

from dsc_vfs_solvent.storage.base import DEFAULT_ACCOUNT_PATH, StorageDriver, StorageError

# Порт SMB по умолчанию.
DEFAULT_SMB_PORT = 445


class SMBDriver(StorageDriver):
    """Драйвер хранения частей файлов в SMB-шаре."""

    def _resource_url(self, *parts: str) -> str:
        """UNC-путь `//server/share/...` к файлу/папке на шаре.

        Принимает сегменты пути, экранирует их. Первый сегмент — имя шары
        (`account.path`), далее сохраняются сегменты как есть.
        """
        share = (self.account.path or "").strip().strip("/\\")
        if not share:
            raise StorageError("SMB: укажите имя общего ресурса (share) в поле 'path'")
        # host может содержать слэши в share (server/share) — поддерживаем
        # host как просто адрес сервера.
        segs = [self.account.host.strip().strip("/\\"), share]
        segs.extend(str(p).strip("/\\") for p in parts)
        return "//" + "/".join(segs)

    def _connect(self) -> None:
        try:
            smbclient.register_session(
                self.account.host,
                username=self.account.login,
                password=self.password,
                port=self.account.port or DEFAULT_SMB_PORT,
                encrypt=None,
            )
        except Exception as exc:  # noqa: BLE001
            raise StorageError(f"SMB: не удалось подключиться: {exc}") from exc
        # Создаём рабочую папку внутри шары, если её нет.
        workdir = self._resource_url(DEFAULT_ACCOUNT_PATH)
        try:
            smbclient.mkdir(workdir)
        except Exception:  # noqa: BLE001
            # Папка уже существует или другой сервер; проверяем доступ.
            pass
        if not self._is_connected():
            raise StorageError("SMB: не удалось подтвердить доступ к шаре")

    def _is_connected(self) -> bool:
        try:
            smbclient.stat(self._resource_url(DEFAULT_ACCOUNT_PATH))
            return True
        except Exception:  # noqa: BLE001
            return False

    def _store(self, message: bytes) -> str:
        return self._do_store(message)

    def _do_store(self, message: bytes) -> str:
        remote_id = self._new_remote_id()
        path = self._resource_url(DEFAULT_ACCOUNT_PATH, remote_id)
        try:
            with smbclient.open_file(path, "wb") as fh:
                fh.write(message)
        except Exception as exc:  # noqa: BLE001
            raise StorageError(f"SMB: ошибка сохранения: {exc}") from exc
        return remote_id

    def _do_fetch(self, remote_id: str) -> bytes:
        path = self._resource_url(DEFAULT_ACCOUNT_PATH, remote_id)
        try:
            with smbclient.open_file(path, "rb") as fh:
                return fh.read()
        except Exception as exc:  # noqa: BLE001
            raise StorageError(f"SMB: ошибка чтения: {exc}") from exc

    def _do_purge(self, remote_id: str) -> bool:
        path = self._resource_url(DEFAULT_ACCOUNT_PATH, remote_id)
        try:
            smbclient.unlink(path)
            return True
        except Exception as exc:  # noqa: BLE001
            raise StorageError(f"SMB: ошибка удаления: {exc}") from exc

    def finish(self) -> None:
        # smbclient держит пул соединений; принудительно закрывать не просим —
        # соединения закроются сами по завершении процесса/пула. No-op, как
        # у WebDAV/S3 (без сохранения состояния между операциями наружу).
        return None

    def _new_remote_id(self) -> str:
        """Сгенерировать уникальное имя файла на шаре."""
        import secrets

        while True:
            candidate = f"dsc_{secrets.token_hex(16)}.blob"
            try:
                smbclient.stat(self._resource_url(DEFAULT_ACCOUNT_PATH, candidate))
            except Exception:  # noqa: BLE001
                return candidate


__all__ = ["SMBDriver"]
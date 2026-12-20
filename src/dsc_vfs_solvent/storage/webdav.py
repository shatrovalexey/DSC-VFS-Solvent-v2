"""Драйвер WebDAV-хранилища.

Хранит части файлов как отдельные документы на WebDAV-сервере (например,
Nextcloud, ownCloud или любой сервер с поддержкой WebDAV). Используется
HTTPS с HTTP Basic Auth, методы WebDAV/HTTP: PUT (сохранение), GET
(получение), DELETE (удаление), MKCOL (создание каталога при подключении).

Реализация на стандартной библиотеке (urllib.request) — новых зависимостей
не добавляет. Так как HTTP-взаимодействие без сохранения состояния, метод
`_is_connected` всегда возвращает True, а `finish` — no-op. Прокси (nginx-слой
proxy-проекта) ядро не знает: за всё отвечает плугин через хук `http_open`.
"""

from __future__ import annotations

import base64
import urllib.error
import urllib.parse
import urllib.request
import uuid

from dsc_vfs_solvent.storage.base import (
    DEFAULT_ACCOUNT_PATH,
    StorageDriver,
    StorageError,
    http_endpoint,
    http_error,
    open_url,
)


class WebDAVDriver(StorageDriver):
    """Драйвер хранения частей на WebDAV-сервере."""

    def _auth_header(self) -> str:
        username = self.account.login or ""
        token = base64.b64encode(f"{username}:{self.password}".encode()).decode()
        return f"Basic {token}"

    def _request(self, remote_id: str | None, method: str, data: bytes | None = None) -> urllib.request.Request:
        request = urllib.request.Request(self._build_url(remote_id), data=data, method=method)
        request.add_header("Authorization", self._auth_header())
        return request

    def _build_url(self, remote_id: str | None = None) -> str:
        endpoint = http_endpoint(self.account.host, self.account.port)
        base = (self.account.path or DEFAULT_ACCOUNT_PATH).strip().rstrip("/") or DEFAULT_ACCOUNT_PATH
        encoded_base = "/".join(
            urllib.parse.quote(part) for part in base.split("/") if part
        )
        if remote_id is None:
            return f"{endpoint}/{encoded_base}"
        return f"{endpoint}/{encoded_base}/{remote_id}"

    def _error(self, prefix: str, exc: Exception) -> StorageError:
        return http_error("WebDAV", prefix, exc)

    def _connect(self) -> None:
        try:
            # Создаём рабочий каталог, если его нет (MKCOL).
            request = self._request(None, "MKCOL")
            try:
                open_url(request, timeout=(self.timeout_connect or 300))
            except urllib.error.HTTPError as exc:
                # 405 (уже существует) или 301/302 (редирект) — не ошибка.
                if exc.code not in (405, 301, 302, 307, 308):
                    raise
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise StorageError(f"WebDAV: не удалось подключиться: {exc}") from exc

    def _is_connected(self) -> bool:
        # HTTP-взаимодействие без состояния — соединение всегда «живо».
        return True

    def _do_store(self, message: bytes) -> str:
        remote_id = uuid.uuid4().hex
        request = self._request(remote_id, "PUT", data=message)
        request.add_header("Content-Type", "application/octet-stream")
        try:
            open_url(request, timeout=(self.timeout_op or 300))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка сохранения", exc) from exc
        return remote_id

    def _do_fetch(self, remote_id: str) -> bytes:
        request = self._request(remote_id, "GET")
        try:
            with open_url(request, timeout=(self.timeout_op or 300)) as resp:
                return resp.read()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка чтения", exc) from exc

    def _do_purge(self, remote_id: str) -> bool:
        request = self._request(remote_id, "DELETE")
        try:
            open_url(request, timeout=(self.timeout_op or 300))
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise self._error("ошибка удаления", exc) from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка удаления", exc) from exc
        return True

    def finish(self) -> None:
        # HTTP без состояния — закрывать нечего.
        return None


__all__ = ["WebDAVDriver"]
"""Драйвер WebDAV-хранилища.

Хранит части файлов как отдельные документы на WebDAV-сервере (например,
Nextcloud, ownCloud или любой сервер с поддержкой WebDAV). Используется
HTTPS с HTTP Basic Auth, методы WebDAV/HTTP: PUT (сохранение), GET
(получение), DELETE (удаление), MKCOL (создание каталога при подключении).

Реализация на стандартной библиотеке (urllib.request) — новых зависимостей
не добавляет. Так как HTTP-взаимодействие без сохранения состояния, метод
`_is_connected` всегда возвращает True, а `finish` — no-op.
"""

from __future__ import annotations

import base64
import uuid
import urllib.error
import urllib.parse
import urllib.request

from dsc_vfs_solvent.storage.base import DEFAULT_ACCOUNT_PATH, StorageDriver, StorageError


class WebDAVDriver(StorageDriver):
    """Драйвер хранения частей на WebDAV-сервере."""

    def _build_url(self, remote_id: str | None = None) -> str:
        # Схема выбирается по порту: 443/0 — HTTPS (публичные WebDAV-серверы),
        # любой другой порт — HTTP (локальные/самостоятельные серверы).
        port = self.account.port or 443
        scheme = "https" if port == 443 else "http"
        netloc = self.account.host
        if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
            netloc = f"{self.account.host}:{port}"
        base = (self.account.path or DEFAULT_ACCOUNT_PATH).strip().rstrip("/") or DEFAULT_ACCOUNT_PATH
        encoded_base = "/".join(
            urllib.parse.quote(part) for part in base.split("/") if part
        )
        if remote_id is None:
            return f"{scheme}://{netloc}/{encoded_base}"
        return f"{scheme}://{netloc}/{encoded_base}/{remote_id}"

    def _opener(self) -> urllib.request.OpenerDirector:
        username = self.account.login or ""
        token = base64.b64encode(f"{username}:{self.password}".encode()).decode()
        auth_header = f"Basic {token}"
        handlers = [
            urllib.request.HTTPHandler(),
            urllib.request.HTTPSHandler(),
        ]
        if self.proxy_url:
            # nginx-прокси (proxy-проект): шлём запросы через него.
            handlers.append(urllib.request.ProxyHandler({"http": self.proxy_url,
                                                         "https": self.proxy_url}))
        opener = urllib.request.build_opener(*handlers)
        opener.addheaders = [("Authorization", auth_header)]
        return opener

    def _error(self, prefix: str, exc: Exception) -> StorageError:
        status = ""
        if isinstance(exc, urllib.error.HTTPError):
            status = f" (HTTP {exc.code})"
        return StorageError(f"WebDAV: {prefix}: {exc}{status}")

    def _connect(self) -> None:
        try:
            # Создаём рабочий каталог, если его нет (MKCOL).
            url = self._build_url()
            request = urllib.request.Request(url, method="MKCOL")
            try:
                self._opener().open(
                    request, timeout=(self.timeout_connect or 300)
                )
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
        url = self._build_url(remote_id)
        request = urllib.request.Request(url, data=message, method="PUT")
        request.add_header("Content-Type", "application/octet-stream")
        try:
            self._opener().open(request, timeout=(self.timeout_op or 300))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка сохранения", exc) from exc
        return remote_id

    def _do_fetch(self, remote_id: str) -> bytes:
        url = self._build_url(remote_id)
        request = urllib.request.Request(url, method="GET")
        try:
            with self._opener().open(request, timeout=(self.timeout_op or 300)) as resp:
                return resp.read()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка чтения", exc) from exc

    def _do_purge(self, remote_id: str) -> bool:
        url = self._build_url(remote_id)
        request = urllib.request.Request(url, method="DELETE")
        try:
            self._opener().open(request, timeout=(self.timeout_op or 300))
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
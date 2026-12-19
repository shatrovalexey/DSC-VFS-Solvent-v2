"""Драйвер VK (vk.com) «Документы» как хранилище частей файлов.

Части файлов сохраняются в личных документах (или документах сообщества)
VK через API «Документы»: `docs.getUploadServer` -> POST файла (multipart) ->
`docs.save`. Чтение — `docs.getById` (поле `url` прямой ссылки), удаление —
`docs.delete`.

⚠️ ЭКСПЕРИМЕНТАЛЬНЫЙ, «НА СТРАХ И РИСК ПОЛЬЗОВАТЕЛЯ»:
- VK не является объектным хранилищем для произвольных данных; массовая
  загрузка шифрованных кусков как «базы данных» нарушает правила сервиса и
  может привести к блокировке аккаунта/приложения;
- нужен user access_token от зарегистрированного «приложения» VK с правом
  `docs`, которое выдаётся поддержкой VK отдельно;
- документы хранятся без перекодирования, но фильтры/форматы сервиса и лимиты
  (например, до 200 МБ на файл) могут меняться; байтовая сохранность не
  гарантируется политикой сервиса;
- антиспам-лимиты API могут блокировать быструю массовую загрузку.

Идентификация в `Account`:
* `login` — user access_token VK (обязательный);
* `password` — не используется (оставьте пустым);
* `path` — необязательный: `group_id` сообщества (со знаком «-»), если грузим
  в документы сообщества; пусто — в личные документы;
* `host`/`port` — не используются.

Реализация на стандартной библиотеке (urllib.request) — новых зависимостей
не добавляет. HTTP без сохранения состояния: `_is_connected` всегда True,
`finish` — no-op.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
import uuid

from dsc_vfs_solvent.storage.base import StorageDriver, StorageError

VK_API = "https://api.vk.com/method"
VK_VERSION = "5.131"


def _urlopen(request, timeout, proxy_url: str = ""):
    """Открыть HTTP-запрос (через nginx-прокси, если задан)."""
    if proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
        return opener.open(request, timeout=timeout)
    return urllib.request.urlopen(request, timeout=timeout)


class VKDriver(StorageDriver):
    """Драйвер хранения частей файлов в документах VK (экспериментально)."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._token = self.account.login or ""

    def _post_params(self, params: dict) -> dict:
        """Дополнить параметры API токеном и версией."""
        out = dict(params)
        out["access_token"] = self._token
        out["v"] = VK_VERSION
        return out

    def _api_call(self, method: str, params: dict) -> dict:
        """Вызвать метод VK API (POST form-urlencoded) и вернуть JSON."""
        data = urllib.parse.urlencode(self._post_params(params)).encode()
        url = f"{VK_API}/{method}"
        request = urllib.request.Request(url, data=data, method="POST")
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
        try:
            with _urlopen(request, timeout=(self.timeout_op or 60), proxy_url=self.proxy_url) as resp:
                result = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise StorageError(f"VK: запрос {method}: {exc}") from exc
        if "error" in result:
            err = result["error"]
            raise StorageError(
                f"VK: {method}: ошибка {err.get('error_code')}: {err.get('error_msg')}"
            )
        return result.get("response", {})

    # -- Интерфейс StorageDriver ---------------------------------------

    def _connect(self) -> None:
        if not self._token:
            raise StorageError("VK: укажите access_token в поле «Логин»")
        # Лёгкая проверка прав: получаем upload_url для документов.
        try:
            self._upload_url()
        except StorageError as exc:
            raise StorageError(f"VK: не удалось подключиться: {exc}") from exc

    def _is_connected(self) -> bool:
        return True

    def _upload_url(self) -> str:
        params = {}
        if (self.account.path or "").strip():
            params["group_id"] = int(self.account.path.strip())
        resp = self._api_call("docs.getUploadServer", params)
        return resp.get("upload_url", "")

    def _upload_file(self, message: bytes) -> str:
        """POST файла multipart на upload_url; вернуть строку для docs.save."""
        upload_url = self._upload_url()
        boundary = "----VKFormBoundary" + uuid.uuid4().hex
        body = bytearray()
        body.extend(
            f"--{boundary}\r\nContent-Disposition: form-data; "
            f'name="file"; filename="part.txt"\r\n'
            f"Content-Type: text/plain\r\n\r\n".encode()
        )
        body.extend(message)
        body.extend(f"\r\n--{boundary}--\r\n".encode())
        request = urllib.request.Request(upload_url, data=bytes(body), method="POST")
        request.add_header("Content-Type", f"multipart/form-data; boundary={boundary}")
        try:
            with _urlopen(request, timeout=(self.timeout_op or 120), proxy_url=self.proxy_url) as resp:
                result = json.loads(resp.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise StorageError(f"VK: загрузка файла: {exc}") from exc
        file_param = result.get("file")
        if not file_param:
            raise StorageError(f"VK: сервер не вернул file для docs.save: {result}")
        return file_param

    def _do_store(self, message: bytes) -> str:
        file_param = self._upload_file(message)
        resp = self._api_call(
            "docs.save",
            {"file": file_param, "title": "part", "tags": "", "return_tags": 0},
        )
        # resp — список; берём первый сохранённый документ.
        doc = resp[0] if isinstance(resp, list) else resp.get("doc", resp)
        doc_id = doc.get("id")
        owner_id = doc.get("owner_id")
        if doc_id is None or owner_id is None:
            raise StorageError(f"VK: docs.save не вернул id документа: {resp}")
        return f"{owner_id}_{doc_id}"

    def _do_fetch(self, remote_id: str) -> bytes:
        resp = self._api_call("docs.getById", {"docs": remote_id})
        # resp — список объектов документов.
        doc = resp[0] if isinstance(resp, list) else resp
        url = doc.get("url") if isinstance(doc, dict) else None
        if not url:
            raise StorageError(f"VK: не удалось получить ссылку на документ {remote_id}")
        request = urllib.request.Request(url, method="GET")
        try:
            with _urlopen(request, timeout=(self.timeout_op or 120), proxy_url=self.proxy_url) as r:
                return r.read()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise StorageError(f"VK: чтение документа: {exc}") from exc

    def _do_purge(self, remote_id: str) -> bool:
        if "_" not in remote_id:
            raise StorageError(f"VK: некорректный id документа: {remote_id}")
        owner_id, doc_id = remote_id.split("_", 1)
        try:
            self._api_call(
                "docs.delete",
                {"owner_id": int(owner_id), "doc_id": int(doc_id)},
            )
        except StorageError:
            # Повторное удаление несуществующего документа — считаем успехом.
            pass
        return True

    def finish(self) -> None:
        # HTTP без состояния — закрывать нечего.
        return None


__all__ = ["VKDriver"]
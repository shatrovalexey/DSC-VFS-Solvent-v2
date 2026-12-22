"""Драйвер S3-совместимого объектного хранилища (S3 / Backblaze B2 / Cloudflare R2).

Части файлов хранятся как объекты в бакете. Аутентификация — AWS Signature
Version 4 (SigV4), подпись считается на стандартной библиотеке (urllib +
hmac), без внешних SDK. Используются методы HTTP: HEAD (проверка бакета при
подключении), PUT (сохранение), GET (получение), DELETE (удаление).

Идентификация в `Account`:
* `host` — endpoint хранилища (например, `s3.eu-central-1.amazonaws.com`,
  `s3.us-east-005.backblazeb2.com` или `<account>.r2.cloudflarestorage.com`);
* `login` — access key (ключ доступа);
* `password` — secret key (секретный ключ, шифруется ключом пользователя);
* `path` — имя **бакета** (одно слово, без слэшей);
* `port` — порт endpoint (0 — использовать 443/HTTPS).

HTTP-взаимодействие без сохранения состояния: `_is_connected` всегда True,
`finish` — no-op. При заданном `proxy_url` запросы идут через nginx-прокси
(общий хелпер `open_url` из `storage.base`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import re
import urllib.error
import urllib.parse
import urllib.request

from dsc_vfs_solvent.storage.base import (
    StorageDriver,
    StorageError,
    http_endpoint,
    http_error,
)

# Регион по умолчанию, если его невозможно вывести из endpoint-хоста.
DEFAULT_REGION = "us-east-1"


class S3Driver(StorageDriver):
    """Драйвер хранения частей в бакете S3-совместимого хранилища."""

    # -- Геометрия запроса ----------------------------------------------

    @property
    def bucket(self) -> str:
        """Имя бакета из `account.path` (одно слово, без слэшей)."""
        name = (self.account.path or "").strip().strip("/")
        if not name or "/" in name:
            raise StorageError(
                "S3: в поле 'path' укажите имя бакета (одно слово, без слэшей)"
            )
        return name

    @property
    def region(self) -> str:
        """Регион из хост-имени `s3.<reg>.amazonaws.com` либо дефолт."""
        m = re.match(r"^s3\.([a-z0-9-]+)\.amazonaws\.com$", self.account.host or "")
        return m.group(1) if m else DEFAULT_REGION

    def _endpoint(self) -> str:
        """Базовый URL хранилища (scheme + host [:port])."""
        return http_endpoint(self.account.host, self.account.port)

    def _object_url(self, key: str) -> str:
        """URL объекта в path-стиле: <endpoint>/<bucket>/<key>."""
        return f"{self._endpoint()}/{self.bucket}/{key}"

    # -- Подпись SigV4 --------------------------------------------------

    def _sign(
        self,
        request: urllib.request.Request,
        payload_hash: str,
        *,
        content_type: str | None = None,
    ) -> None:
        """Подписать запрос AWS SigV4 и добавить заголовки авторизации.

        `payload_hash` — SHA-256 тела запроса (для пустого тела — SHA-256
        пустой строки). Заголовки Host/x-amz-* берутся из уже построенного
        запроса.
        """
        access_key = self.account.login or ""
        secret_key = self.password

        now = dt.datetime.now(dt.UTC)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        url = urllib.parse.urlparse(request.full_url)
        canonical_uri = urllib.parse.quote(url.path or "/", safe="/")
        # Канонический querystring (сортированный по ключу).
        qpairs = sorted(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        canonical_query = "&".join(
            f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
            for k, v in qpairs
        )

        # Канонические заголовки должны совпадать с теми, что реально шлём.
        headers = {
            "host": url.netloc,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if content_type:
            headers["content-type"] = content_type
        signed_headers = ";".join(sorted(headers))
        canonical_headers = "".join(
            f"{k}:{v.strip()}\n" for k, v in sorted(headers.items())
        )

        canonical_request = "\n".join([  # noqa: FLY002 - выравнивание SigV4-запроса
            request.get_method(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash,
        ])

        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join([
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            hashlib.sha256(canonical_request.encode()).hexdigest(),
        ])

        def hmac_sha256(key: bytes, msg: str) -> bytes:
            return hmac.new(key, msg.encode(), hashlib.sha256).digest()

        k_date = hmac_sha256(("AWS4" + secret_key).encode(), date_stamp)
        k_region = hmac_sha256(k_date, self.region)
        k_service = hmac_sha256(k_region, "s3")
        k_signing = hmac_sha256(k_service, "aws4_request")
        signature = hmac.new(k_signing, string_to_sign.encode(), hashlib.sha256).hexdigest()

        authorization = (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )

        request.add_header("Host", url.netloc)
        request.add_header("x-amz-date", amz_date)
        request.add_header("x-amz-content-sha256", payload_hash)
        if content_type:
            request.add_header("Content-Type", content_type)
        request.add_header("Authorization", authorization)

    def _prepare_request(self, request: urllib.request.Request) -> None:
        """Подписать запрос SigV4 (по умолчанию — no-op в базовом драйвере).

        Подпись считается по телу запроса (`request.data`), поэтому общий
        `_open` в базовом классе вызывается перед отправкой автоматически.
        """
        data = request.data or b""
        payload_hash = hashlib.sha256(data).hexdigest()
        # Только PUT несёт тело — для остальных методов Content-Type не шлём.
        content_type = (
            "application/octet-stream"
            if request.get_method() == "PUT" and data
            else None
        )
        self._sign(request, payload_hash, content_type=content_type)

    def _open(self, request: urllib.request.Request, timeout: int | None = None):
        """Подготовить (подписать) и отправить запрос."""
        return super()._open(
            request,
            timeout=(timeout if timeout is not None else (self.timeout_op or 60)),
        )

    # -- Интерфейс StorageDriver ----------------------------------------

    def _connect(self) -> None:
        # Проверяем доступность и права: HEAD на бакет.
        request = urllib.request.Request(
            self._endpoint() + "/" + urllib.parse.quote(self.bucket),
            method="HEAD",
        )
        try:
            self._open(request, timeout=(self.timeout_connect or 30))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise StorageError(f"S3: не удалось подключиться: {exc}") from exc

    def _is_connected(self) -> bool:
        # HTTP без состояния — соединение всегда «живо».
        return True

    def _do_store(self, message: bytes) -> str:
        key = hashlib.sha256(message).hexdigest()
        request = urllib.request.Request(self._object_url(key), data=message, method="PUT")
        try:
            self._open(request)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка сохранения", exc) from exc
        return key

    def _do_fetch(self, remote_id: str) -> bytes:
        request = urllib.request.Request(self._object_url(remote_id), method="GET")
        try:
            with self._open(request) as resp:
                return resp.read()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка чтения", exc) from exc

    def _do_purge(self, remote_id: str) -> bool:
        request = urllib.request.Request(self._object_url(remote_id), method="DELETE")
        try:
            self._open(request)
        except urllib.error.HTTPError as exc:
            # 404 — объект уже отсутствует, считаем удалением успешным.
            if exc.code != 404:
                raise self._error("ошибка удаления", exc) from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка удаления", exc) from exc
        return True

    def finish(self) -> None:
        # HTTP без состояния — закрывать нечего.
        return None

    def _error(self, prefix: str, exc: Exception) -> StorageError:
        return http_error("S3", prefix, exc)


__all__ = ["S3Driver"]
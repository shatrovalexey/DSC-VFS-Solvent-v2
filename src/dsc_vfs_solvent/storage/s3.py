"""Драйвер S3-совместимого объектного хранилища (S3 / Backblaze B2 / Cloudflare R2).

Части файлов хранятся как объекты в бакете S3-совместимого хранилища.
Аутентификация — AWS Signature Version 4 (SigV4) с access key и secret key.
Методы: PUT (сохранение), GET (получение), DELETE (удаление).

Идентификация в `Account`:
* `host` — endpoint хранилища (например, `s3.eu-central-1.amazonaws.com`,
  `s3.us-east-005.backblazeb2.com` или `https://<account>.r2.cloudflarestorage.com`);
* `login` — access key (ключ доступа);
* `password` — secret key (секретный ключ, шифруется ключом пользователя);
* `path` — имя **бакета** (одно слово, без слэшей);
* `port` — порт endpoint (0 — использовать 443).

Реализация на стандартной библиотеке (urllib.request + hmac) — новых
зависимостей не добавляет. Так как HTTP-взаимодействие без состояния,
метод `_is_connected` всегда возвращает True, а `finish` — no-op.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import re
import urllib.error
import urllib.parse
import urllib.request

from dsc_vfs_solvent.storage.base import StorageDriver, StorageError

# Регион по умолчанию, если его невозможно вывести из endpoint.
DEFAULT_REGION = "us-east-1"


class S3Driver(StorageDriver):
    """Драйвер хранения частей в S3-совместимом объектном хранилище."""

    # -- Геометрия запроса ----------------------------------------------

    @property
    def bucket(self) -> str:
        bucket = (self.account.path or "").strip().strip("/")
        if not bucket or "/" in bucket:
            raise StorageError(
                "S3: в поле 'path' укажите имя бакета (одно слово, без слэшей)"
            )
        return bucket

    @property
    def region(self) -> str:
        """Определить регион из endpoint-хоста (s3.<reg>.amazonaws.com)."""
        m = re.match(r"^s3\.([a-z0-9-]+)\.amazonaws\.com$", self.account.host)
        if m:
            return m.group(1)
        return DEFAULT_REGION

    def _endpoint(self) -> str:
        host = self.account.host.strip()
        # Схема выбирается по порту: 443/0 — HTTPS (публичные S3-endpoint'ы),
        # любой другой порт — HTTP (локальные/самостоятельные серверы).
        port = self.account.port or 443
        scheme = "https" if port == 443 else "http"
        netloc = host
        if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
            netloc = f"{host}:{port}"
        return f"{scheme}://{netloc}"

    def _object_url(self, key: str) -> str:
        """URL объекта в path-стиле: /bucket/key."""
        return f"{self._endpoint()}/{self.bucket}/{key}"

    def _connect(self) -> None:
        # Проверяем доступность и права: HEAD на бакет.
        request = urllib.request.Request(
            self._endpoint() + "/" + urllib.parse.quote(self.bucket),
            method="HEAD",
        )
        try:
            self._sign(request, hashlib.sha256(b"").hexdigest(), body=b"")
            self._open(request, timeout=(self.timeout_connect or 30))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise StorageError(f"S3: не удалось подключиться: {exc}") from exc

    def _is_connected(self) -> bool:
        # HTTP-взаимодействие без состояния — соединение всегда «живо».
        return True

    # -- Подпись SigV4 --------------------------------------------------

    def _sign(
        self,
        request: urllib.request.Request,
        payload_hash: str,
        body: bytes,
        content_type: str | None = None,
    ) -> None:
        """Подписать запрос AWS SigV4 и добавить заголовки авторизации."""
        access_key = self.account.login or ""
        secret_key = self.password
        now = dt.datetime.now(dt.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")

        url = urllib.parse.urlparse(request.full_url)
        path = url.path or "/"
        canonical_uri = urllib.parse.quote(path, safe="/")

        # Канонический querystring (сортированный).
        query_pairs = sorted(urllib.parse.parse_qsl(url.query, keep_blank_values=True))

        headers = {
            "host": url.netloc,
            "x-amz-content-sha256": payload_hash,
            "x-amz-date": amz_date,
        }
        if content_type:
            headers["content-type"] = content_type

        canonical_headers = "".join(
            f"{k}:{v.strip()}\n" for k, v in sorted(headers.items())
        )
        signed_headers = ";".join(sorted(headers))

        canonical_query = "&".join(
            f"{urllib.parse.quote(k, safe='')}={urllib.parse.quote(v, safe='')}"
            for k, v in query_pairs
        )

        canonical_request = "\n".join(
            [
                request.get_method(),
                canonical_uri,
                canonical_query,
                canonical_headers,
                signed_headers,
                payload_hash,
            ]
        )

        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode()).hexdigest(),
            ]
        )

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
        request.add_header("x-amz-content-sha256", payload_hash)
        request.add_header("x-amz-date", amz_date)
        if content_type:
            request.add_header("Content-Type", content_type)
        request.add_header("Authorization", authorization)

def _open(
    self, request: urllib.request.Request, timeout: int | None = None
) -> urllib.request.Response:
    if self.proxy_url:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({"http": self.proxy_url,
                                         "https": self.proxy_url})
        )
        return opener.open(request, timeout=(timeout if timeout is not None else (self.timeout_op or 60)))
    return urllib.request.urlopen(request, timeout=(timeout if timeout is not None else (self.timeout_op or 60)))

    def _error(self, prefix: str, exc: Exception) -> StorageError:
        status = ""
        if isinstance(exc, urllib.error.HTTPError):
            status = f" (HTTP {exc.code})"
        return StorageError(f"S3: {prefix}: {exc}{status}")

    # -- Операции -------------------------------------------------------

    def _do_store(self, message: bytes) -> str:
        key = hashlib.sha256(message).hexdigest()
        payload_hash = hashlib.sha256(message).hexdigest()
        request = urllib.request.Request(
            self._object_url(key), data=message, method="PUT"
        )
        request.add_header("Content-Type", "application/octet-stream")
        try:
            self._sign(request, payload_hash, message, content_type="application/octet-stream")
            self._open(request)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка сохранения", exc) from exc
        return key

    def _do_fetch(self, remote_id: str) -> bytes:
        payload_hash = hashlib.sha256(b"").hexdigest()
        request = urllib.request.Request(self._object_url(remote_id), method="GET")
        try:
            self._sign(request, payload_hash, b"")
            with self._open(request) as resp:
                return resp.read()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка чтения", exc) from exc

    def _do_purge(self, remote_id: str) -> bool:
        payload_hash = hashlib.sha256(b"").hexdigest()
        request = urllib.request.Request(self._object_url(remote_id), method="DELETE")
        try:
            self._sign(request, payload_hash, b"")
            self._open(request)
        except urllib.error.HTTPError as exc:
            if exc.code != 404:
                raise self._error("ошибка удаления", exc) from exc
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise self._error("ошибка удаления", exc) from exc
        return True

    def finish(self) -> None:
        # HTTP без состояния — закрывать нечего.
        return None


__all__ = ["S3Driver"]
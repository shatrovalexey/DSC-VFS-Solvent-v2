"""Абстрактный интерфейс драйвера хранилища."""

from __future__ import annotations

import secrets
import time
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from collections.abc import Callable
from typing import Self

from dsc_vfs_solvent.hooks import hooks
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import Account

log = get_logger(__name__)

# Рабочая папка/раздел для хранения частей по умолчанию: если для аккаунта
# не задан `account.path`, части сохраняются в папке с этим именем
# (для FTP/FTPS/SFTP/IMAP/WebDAV). Не используется драйверами, где `path`
# имеет другое значение (S3 — имя бакета, VK — group_id).
DEFAULT_ACCOUNT_PATH = "_vfs"


# -- Общие хелперы HTTP-драйверов (S3 / WebDAV / VK) -------------------


def http_endpoint(host: str, port: int | None) -> str:
    """Собрать endpoint `scheme://host[:port]` по типовому порту.

    Схема выбирается по порту: 443/0 — HTTPS (публичные серверы), любой
    другой порт — HTTP (локальные/самостоятельные). Порт добавляется в
    netloc, только если он нестандартный для выбранной схемы.
    """
    port = port or 443
    scheme = "https" if port == 443 else "http"
    netloc = host
    if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
        netloc = f"{host}:{port}"
    return f"{scheme}://{netloc}"


def open_url(request: urllib.request.Request, timeout: int | None = None):
    """Открыть HTTP-запрос, делегируя в общий реестр хуков (`hooks.http_open`).

    Ядро не знает о транспорте: без плугина хук открывает запрос напрямую, а
    внешний плугин (см. `settings.extension`) может полностью заменить способ
    открытия (в т.ч. через собственный HTTP-транспорт).
    """
    return hooks.http_open(request, timeout=timeout)


def http_error(label: str, prefix: str, exc: Exception) -> StorageError:
    """Собрать StorageError с кодом HTTP-ответа, если он есть.

    Единый формат сообщений об ошибке для HTTP-драйверов
    (`<label>: <prefix>: <exc> (HTTP <code>)`).
    """
    status = ""
    if isinstance(exc, urllib.error.HTTPError):
        status = f" (HTTP {exc.code})"
    return StorageError(f"{label}: {prefix}: {exc}{status}")


def http_read_body(
    request: urllib.request.Request,
    timeout: int | None,
    error_factory: Callable[[Exception], StorageError],
    open_fn: Callable = open_url,
) -> bytes:
    """Прочитать тело HTTP-ответа и обернуть сетевые ошибки в StorageError.

    Общий для fetch HTTP-драйверов (S3 / WebDAV / VK): открывает запрос,
    читает `resp.read()`, а ошибки сети/протокола (URLError, OSError,
    ValueError) превращает в `StorageError` через `error_factory`.
    """
    try:
        with open_fn(request, timeout) as resp:
            return resp.read()
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise error_factory(exc) from exc


def http_delete_ignore404(
    request: urllib.request.Request,
    timeout: int | None,
    error_factory: Callable[[Exception], StorageError],
    open_fn: Callable = open_url,
) -> bool:
    """Удалить объект HTTP-методом DELETE, считая HTTP 404 успехом.

    Общий для purge S3/WebDAV: 404 означает, что объект уже отсутствует, —
    удаление считается успешным. Любые другие ошибки сети/протокола
    превращаются в `StorageError` через `error_factory`.
    """
    try:
        open_fn(request, timeout)
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise error_factory(exc) from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise error_factory(exc) from exc
    return True


def new_blob_remote_id(stat: Callable[[str], object]) -> str:
    """Сгенерировать уникальное имя `dsc_<hex>.blob` для части файла.

    `stat` — вызываемая, проверяющая наличие имени в хранилище
    (например, `self.connection.stat` у SFTP или `smbclient.stat` у SMB).
    Если имя свободно, `stat` бросает исключение — тогда имя возвращается.
    """
    while True:
        candidate = f"dsc_{secrets.token_hex(16)}.blob"
        try:
            stat(candidate)
        except Exception:  # noqa: BLE001
            return candidate


class StorageError(RuntimeError):
    """Ошибка взаимодействия с внешним хранилищем."""


class StorageDriver(ABC):
    """Базовый класс драйвера внешнего хранилища.

    Драйвер отвечает за низкоуровневые операции с конкретной службой
    (FTP, IMAP и т.д.): сохранение, получение и удаление бинарных частей.

    Соединение устанавливается в `prepare`; при неудаче попытка повторяется
    до `max_attempts` раз. Методы `_store`, `_fetch`, `_purge` перед каждой
    операцией вызывают `_ensure_ready`: если `_is_connected` сообщает, что
    соединение неактуально, драйвер автоматически переподключается через
    `prepare`.
    """

    def __init__(
        self,
        account: Account,
        password: str,
        chunk_size: int,
        max_attempts: int = 3,
        timeout_connect: int | None = None,
        timeout_op: int | None = None,
        op_retries: int = 3,
        retry_delay: float = 1.0,
    ) -> None:
        self.account = account
        self.password = password
        self.chunk_size = chunk_size
        self.max_attempts = max(1, max_attempts)
        # Число повторов операции (store/fetch/purge) и пауза между ними.
        self.op_retries = max(0, op_retries)
        self.retry_delay = max(0.0, float(retry_delay))
        # Таймауты: явное значение из account (timeout_connect/timeout_op),
        # переданный параметр, либо дефолт из AppSettings — если ничего не
        # задано, используем разумные значения по умолчанию.
        self.timeout_connect = timeout_connect
        self.timeout_op = timeout_op

    def prepare(self) -> Self:
        """Установить соединение, повторив попытку до `max_attempts` раз.

        Пауза между попытками растёт линейно (`retry_delay * attempt`),
        чтобы справляться с временными лимитами на частоту подключений
        (например rate-limit Яндекса по IMAP) и не долбить сервер подряд.
        При `retry_delay=0` задержки нет (совместимо с мгновенными тестами).
        """
        last_error: Exception | None = None
        for attempt in range(1, self.max_attempts + 1):
            try:
                self._connect()
                return self
            except StorageError as exc:
                last_error = exc
                log.warning(
                    "Не удалось подключиться к %s (попытка %s/%s): %s",
                    self.account.driver, attempt, self.max_attempts, exc,
                )
                # Закрываем частично установленное соединение перед повтором.
                try:
                    self.finish()
                except Exception:  # noqa: BLE001
                    pass
                if attempt < self.max_attempts and self.retry_delay:
                    time.sleep(self.retry_delay * attempt)
        raise StorageError(
            f"Не удалось подключиться к {self.account.driver}: {last_error}"
        ) from last_error

    def _reconnect(self) -> None:
        """Принудительно закрыть и переустановить соединение."""
        try:
            self.finish()
        except Exception:  # noqa: BLE001
            pass
        self.prepare()

    def _run_with_retry(self, op, *args):
        """Выполнить операцию с повторами и переподключением между попытками.

        `op` — вызываемый, соответствующий `_do_store/_do_fetch/_do_purge` для
        текущего (живого) соединения. При `StorageError` операция повторяется
        до `op_retries` раз: между попытками соединение перезапускается через
        `_reconnect` и делается растущая пауза `retry_delay * (попытка)`.
        Драйвер может переопределить `_should_retry`, чтобы не повторять
        неустранимые ошибки (например 404).
        """
        last_error: Exception | None = None
        for attempt in range(self.op_retries + 1):
            try:
                return op()
            except StorageError as exc:
                last_error = exc
                log.warning(
                    "Операция с %s не удалась (попытка %s/%s): %s",
                    self.account.driver, attempt + 1, self.op_retries + 1, exc,
                )
                if attempt >= self.op_retries or not self._should_retry(exc):
                    break
                self._reconnect()
                if self.retry_delay:
                    time.sleep(self.retry_delay * (attempt + 1))
        # Цикл гарантирует, что до этих строк доходят только при наличии
        # пойманного StorageError (успешная итерация завершается `return op()`).
        assert isinstance(last_error, StorageError)
        raise last_error

    def _should_retry(self, error: StorageError) -> bool:
        """Определить, стоит ли повторять операцию при данной ошибке.

        По умолчанию повторяются все StorageError. Драйверы с «неустранимыми»
        ошибками (например 404 Not Found — объект уже удалён) переопределяют
        метод и возвращают False для таких ошибок, чтобы не тратить попытки.
        """
        return True

    @abstractmethod
    def _connect(self) -> None:
        """Установить соединение и подготовить рабочую область."""

    def _is_connected(self) -> bool:
        """Проверить, что соединение живо.

        По умолчанию соединение считается живым; драйверы с долгоживущими
        соединениями (FTP, IMAP и т.д.) переопределяют метод реальной
        проверкой.
        """
        return True

    def _ensure_ready(self) -> None:
        """Проверить соединение и переподключиться при необходимости."""
        if not self._is_connected():
            log.warning(
                "Соединение с %s неактуально, переподключаемся",
                self.account.driver,
            )
            self.prepare()

    def _prepare_request(self, request: urllib.request.Request) -> None:
        """Подготовить HTTP-запрос к отправке (no-op по умолчанию).

        Драйверы с постобработкой запроса (подпись SigV4, аутентификация
        заголовком и т.п.) переопределяют метод и добавляют необходимые
        заголовки/тело до отправки.
        """

    def _open(self, request: urllib.request.Request, timeout: int | None = None):
        """Подготовить запрос и отправить его через общий хук HTTP-открытия."""
        self._prepare_request(request)
        return open_url(request, timeout=timeout)

    def store(self, message: bytes) -> str:
        """Сохранить часть файла, вернуть идентификатор в хранилище."""
        return self._store(message)

    def _store(self, message: bytes) -> str:
        """Сохранить часть файла с повторами и переподключением.

        Каждая попытка перепроверяет актуальность соединения (`_ensure_ready`),
        затем выполняет `_do_store`. При `StorageError` повторяется до
        `op_retries` раз.
        """
        return self._run_with_retry(
            lambda: self._store_once(message)
        )

    def _store_once(self, message: bytes) -> str:
        self._ensure_ready()
        return self._do_store(message)

    @abstractmethod
    def _do_store(self, message: bytes) -> str:
        """Низкоуровневое сохранение части файла (соединение уже проверено)."""

    def fetch(self, remote_id: str) -> bytes:
        """Получить часть файла по идентификатору."""
        return self._fetch(remote_id)

    def _fetch(self, remote_id: str) -> bytes:
        """Получить часть файла с повторами и переподключением."""
        return self._run_with_retry(
            lambda: self._fetch_once(remote_id)
        )

    def _fetch_once(self, remote_id: str) -> bytes:
        self._ensure_ready()
        return self._do_fetch(remote_id)

    @abstractmethod
    def _do_fetch(self, remote_id: str) -> bytes:
        """Низкоуровневое получение части файла (соединение уже проверено)."""

    def purge(self, remote_id: str) -> bool:
        """Удалить часть файла."""
        return self._purge(remote_id)

    def _purge(self, remote_id: str) -> bool:
        """Удалить часть файла с повторами и переподключением."""
        return self._run_with_retry(
            lambda: self._purge_once(remote_id)
        )

    def _purge_once(self, remote_id: str) -> bool:
        self._ensure_ready()
        return self._do_purge(remote_id)

    @abstractmethod
    def _do_purge(self, remote_id: str) -> bool:
        """Низкоуровневое удаление части файла (соединение уже проверено)."""

    @abstractmethod
    def finish(self) -> None:
        """Закрыть соединение."""
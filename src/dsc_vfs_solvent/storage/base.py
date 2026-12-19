"""Абстрактный интерфейс драйвера хранилища."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Self

from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import Account

log = get_logger(__name__)

# Рабочая папка/раздел для хранения частей по умолчанию: если для аккаунта
# не задан `account.path`, части сохраняются в папке с этим именем
# (для FTP/FTPS/SFTP/IMAP/WebDAV). Не используется драйверами, где `path`
# имеет другое значение (S3 — имя бакета, VK — group_id).
DEFAULT_ACCOUNT_PATH = "_vfs"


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
    ) -> None:
        self.account = account
        self.password = password
        self.chunk_size = chunk_size
        self.max_attempts = max(1, max_attempts)
        # Таймауты: явное значение из account (timeout_connect/timeout_op),
        # переданный параметр, либо дефолт из AppSettings — если ничего не
        # задано, используем разумные значения по умолчанию.
        self.timeout_connect = timeout_connect
        self.timeout_op = timeout_op

    def prepare(self) -> Self:
        """Установить соединение, повторив попытку до `max_attempts` раз."""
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
        raise StorageError(
            f"Не удалось подключиться к {self.account.driver}: {last_error}"
        ) from last_error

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

    def store(self, message: bytes) -> str:
        """Сохранить часть файла, вернуть идентификатор в хранилище."""
        return self._store(message)

    def _store(self, message: bytes) -> str:
        """Сохранить часть файла.

        Перед операцией проверяется актуальность соединения; при
        необходимости выполняется переподключение.
        """
        self._ensure_ready()
        return self._do_store(message)

    @abstractmethod
    def _do_store(self, message: bytes) -> str:
        """Низкоуровневое сохранение части файла (соединение уже проверено)."""

    def fetch(self, remote_id: str) -> bytes:
        """Получить часть файла по идентификатору."""
        return self._fetch(remote_id)

    def _fetch(self, remote_id: str) -> bytes:
        """Получить часть файла.

        Перед операцией проверяется актуальность соединения; при
        необходимости выполняется переподключение.
        """
        self._ensure_ready()
        return self._do_fetch(remote_id)

    @abstractmethod
    def _do_fetch(self, remote_id: str) -> bytes:
        """Низкоуровневое получение части файла (соединение уже проверено)."""

    def purge(self, remote_id: str) -> bool:
        """Удалить часть файла."""
        return self._purge(remote_id)

    def _purge(self, remote_id: str) -> bool:
        """Удалить часть файла.

        Перед операцией проверяется актуальность соединения; при
        необходимости выполняется переподключение.
        """
        self._ensure_ready()
        return self._do_purge(remote_id)

    @abstractmethod
    def _do_purge(self, remote_id: str) -> bool:
        """Низкоуровневое удаление части файла (соединение уже проверено)."""

    @abstractmethod
    def finish(self) -> None:
        """Закрыть соединение."""
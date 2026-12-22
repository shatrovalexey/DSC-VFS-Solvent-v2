"""Менеджер хранения: потоковая нарезка, шифрование и распределение частей.

Реализует основную бизнес-логику децентрализованного хранения:

1. Файл читается часть за частью (chunk), каждая часть шифруется
   AES-256-CFB со случайным паролем и отправляется в хранилище.
2. При чтении части скачиваются из хранилищ, расшифровываются и
   записываются на место (position * chunk_size) — файл не держится
   в оперативной памяти целиком.
3. Шифрование/отправка и скачивание/расшифровка выполняются
   многопоточно (ThreadPoolExecutor), память ограничена размером
   буфера активных частей.

Все операции выполняются в контексте user_id — пользователь видит только
свои файлы и свои аккаунты (многопользовательность). Пароли аккаунтов
расшифровываются ключом пользователя (user_key).
"""

from __future__ import annotations

import hashlib
import queue
import random
import shutil
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, as_completed, wait
from pathlib import Path

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import Account, FileItem, FileNode
from dsc_vfs_solvent.storage.base import StorageDriver, StorageError
from dsc_vfs_solvent.storage.driver_cache import DriverCache
from dsc_vfs_solvent.storage.factory import build_driver
from dsc_vfs_solvent.storage.worker import (
    OP_FETCH_CHUNK,
    OP_PURGE_CHUNK,
    OP_STORE_CHUNK,
    ChunkWorkerClient,
)

log = get_logger(__name__)

# Размер пула частей, одновременно находящихся в памяти при сохранении.
# Если пул заполнен, отправляется произвольная часть из 2-х; на место
# отправленной — следующая часть из потока. Размер части задаётся параметром
# chunk_size, поэтому пиковая память пула ≈ CHUNK_POOL_SIZE * chunk_size.
CHUNK_POOL_SIZE = 2

# Максимум частей, запущенных в executor одновременно (не завершённых).
# Когда лимит исчерпан, перед повторной отправкой ждём завершения хотя бы
# одной части — это ограничивает пиковое число in-flight задач, чтобы
# память не растёт линейно с размером файла.
MAX_IN_FLIGHT = 32


def _to_bytes(value) -> bytes:
    """Перевести IPC-значение в bytes (worker отдаёт родные байты)."""
    if isinstance(value, bytes):
        return value
    return bytes(value or b"")


class StorageManager:
    """Высокоуровневые операции: store, fetch, purge, sync, backup, restore."""

    def __init__(
        self,
        db: Database,
        chunk_size: int = 200 * 1024,
        driver_factory: Callable[[Account], StorageDriver] | None = None,
        driver_cache: DriverCache | None = None,
        master_key: str | None = None,
        storage_timeouts: dict[str, dict[str, int]] | None = None,
        op_retries: int = 3,
        retry_delay: float = 1.0,
        chunk_worker: ChunkWorkerClient | None = None,
        account_password: Callable[[int, int], str] | None = None,
    ) -> None:
        self.db = db
        self.chunk_size = chunk_size
        # Дефолтные таймауты по типу драйвера (из AppSettings.storage_timeouts),
        # используется дефолтной фабрикой драйверов (без внедрённой фабрики).
        self.storage_timeouts = storage_timeouts
        # Параметры повторов операций (из AppSettings.storage_retries).
        self.op_retries = max(0, op_retries)
        self.retry_delay = max(0.0, float(retry_delay))
        # Фабрика драйверов хранилища. Создаёт экземпляр нужного драйвера для
        # аккаунта (в т.ч. расшифровывает пароль аккаунта ключом пользователя
        # внутри — менеджер не знает о user_key). Внедряется из зависимостей.
        if driver_factory is None:
            driver_factory = self._build_driver
        self._driver_factory = driver_factory
        # Общий кэш драйверов (живёт на уровне приложения). Если передан,
        # соединения переиспользуются между отдельными операциями.
        self.driver_cache = driver_cache
        # Серверный master-ключ для шифрования/расшифровки ключей частей
        # файлов (FileNode.password). Если не задан — пароли частей хранятся
        # в открытом виде (поведение по умолчанию для обратной совместимости).
        self.master_key = master_key
        # Изолированный worker-процесс (транспорт частей), обязателен.
        # Операции store/fetch/purge части маршрутизируются через него.
        self.chunk_worker = chunk_worker
        # Колбэк расшифровки пароля аккаунта (account_id, user_id) -> str.
        # Нужен, чтобы передать пароль в worker-процесс; внедряется из
        # зависимостей (через keyring). Если None — worker-ветка недоступна.
        self._account_password = account_password

    def _worker_active(self) -> bool:
        """Активен ли транспорт через worker-процесс.

        Worker обязателен, но конкретная ветка активна только если процесс
        жив и есть колбэк расшифровки пароля аккаунта.
        """
        return bool(
            self.chunk_worker is not None
            and self.chunk_worker.enabled
            and self.chunk_worker.healthy()
            and self._account_password is not None
        )

    def _worker_password(self, account_id: int, user_id: int) -> str:
        """Расшифровать пароль аккаунта для передачи в worker."""
        assert self._account_password is not None
        return self._account_password(account_id, user_id) or ""

    def _purge_remote(
        self, account: Account, remote_id: str, user_id: int | None = None
    ) -> bool:
        """Удалить remote-часть через worker или inline-драйвер.

        Общая точка удаления отдельной части: при активном worker маршрутизирует
        `purge` в изолированный процесс, иначе — через inline-драйвер (из
        общего кэша, если он есть).
        """
        if self._worker_active() and user_id is not None:
            self.chunk_worker.dispatch(
                OP_PURGE_CHUNK,
                {
                    "user_id": user_id,
                    "account_id": account.id,
                    "remote_id": remote_id,
                    "password": self._worker_password(account.id, user_id),
                },
            )
            return True
        driver = self._driver_factory(account).prepare()
        try:
            return driver.purge(remote_id)
        finally:
            driver.finish()

    def _fetch_decrypt_verify(self, driver, node: FileNode) -> bytes:
        """Прочитать часть с драйвера, расшифровать и проверить целостность.

        Общая для миграции и репликации последовательность: fetch → decrypt
        (пароль части) → контроль суммы SHA-256 при расхождении бросает
        `StorageError`. Возвращает расшифрованные байты части.
        """
        payload = driver.fetch(node.remote_id)
        data = self._decrypt_chunk(
            payload,
            self._decrypt_node_password(node.password),
            node.file_item_id,
            node.position,
        )
        if node.checksum:
            actual = hashlib.sha256(data).hexdigest()
            if actual != node.checksum:
                raise StorageError(
                    f"Контрольная сумма части {node.position} не совпадает "
                    f"(ожидалось {node.checksum}, получено {actual})"
                )
        return data

    def _add_file_node(
        self,
        file_id: str,
        account_id: int,
        remote_id: str,
        password: str,
        checksum: str | None,
        position: int,
    ) -> None:
        """Создать запись части в БД после успешного сохранения remote.

        Единый способ добавить `FileNode`: remote-часть уже записана во
        внешнее хранилище, сюда кладётся её связка с файлом и аккаунтом.
        Пароль части шифруется серверным master-ключом.
        """
        with self.db.session() as session:
            session.add(
                FileNode(
                    file_item_id=file_id,
                    account_id=account_id,
                    remote_id=remote_id,
                    password=self._encrypt_node_password(password),
                    checksum=checksum,
                    position=position,
                )
            )
            session.flush()

    def _set_replication(self, file_id: str, user_id: int, level: str) -> None:
        """Обновить поле `replication` файла на заданный уровень.

        Безопасно: не трогает файл, если он исчез или принадлежит другому
        пользователю. Общий для replicate_file/dereplicate_file.
        """
        with self.db.session() as session:
            db_item = session.get(FileItem, file_id)
            if db_item is not None and db_item.user_id == user_id:
                db_item.replication = level

    def _purge_nodes(
        self,
        nodes: list[FileNode],
        user_id: int,
        ignore_errors: bool = False,
    ) -> None:
        """Удалить remote-части набора узлов с переиспользованием соединений.

        Драйверы создаются по одному на аккаунт и переиспользуются между
        узлами (эффективнее, чем prepare() на каждую часть). При
        `ignore_errors=True` ошибка удаления отдельной части не прерывает
        остальные; иначе первая ошибка пробрасывается.
        """
        connections: dict[int, StorageDriver] = {}
        try:
            for node in nodes:
                account = self.db.repos.accounts.get(node.account_id, user_id)
                if account is None:
                    continue
                try:
                    driver = connections.get(account.id)
                    if driver is None:
                        driver = self._driver_factory(account).prepare()
                        connections[account.id] = driver
                    driver.purge(node.remote_id)
                except Exception:
                    if not ignore_errors:
                        raise
        finally:
            for driver in connections.values():
                try:
                    driver.finish()
                except Exception:  # noqa: BLE001
                    pass

    # -- Переиспользование авторизованных драйверов -------------------------

    class _DriverPool:
        """Пул авторизованных драйверов на одну операцию с файлом.

        Драйверы берутся из общего `DriverCache` (если он передан менеджеру)
        — тогда соединения переиспользуются между операциями. В противном
        случае пул создаёт свои драйверы на одну операцию.

        `get(account)` возвращает (драйвер, блокировка) для аккаунта.
        `drop(account_id)` закрывает и выбрасывает сломанный драйвер — при
        следующем `get` он будет создан заново.
        `close()` — no-op для общего кэша (он живёт дольше операции);
        для собственных драйверов закрывает их.
        """

        def __init__(self, driver_factory, driver_cache: DriverCache | None = None) -> None:
            self._driver_factory = driver_factory
            self._cache = driver_cache
            # Собственный кэш используется, только если общий не задан.
            self._own_drivers: dict[int, StorageDriver] = {}
            self._own_locks: dict[int, threading.Lock] = {}

        def get(self, account: Account) -> tuple[StorageDriver, threading.Lock]:
            if self._cache is not None:
                return self._cache.get(account)
            driver = self._own_drivers.get(account.id)
            if driver is None:
                driver = self._driver_factory(account).prepare()
                self._own_drivers[account.id] = driver
                self._own_locks[account.id] = threading.Lock()
            return driver, self._own_locks[account.id]

        def drop(self, account_id: int) -> None:
            if self._cache is not None:
                self._cache.drop(account_id)
                return
            driver = self._own_drivers.pop(account_id, None)
            self._own_locks.pop(account_id, None)
            if driver is not None:
                try:
                    driver.finish()
                except Exception:  # noqa: BLE001
                    pass

        def close(self) -> None:
            # Общий кэш не закрываем — он переиспользуется между операциями.
            if self._cache is not None:
                return
            for driver in self._own_drivers.values():
                try:
                    driver.finish()
                except Exception:  # noqa: BLE001
                    pass
            self._own_drivers.clear()
            self._own_locks.clear()

    def _new_driver_pool(self) -> _DriverPool:
        return self._DriverPool(self._driver_factory, self.driver_cache)

    # -- Утилиты ----------------------------------------------------------

    def _build_driver(self, account: Account) -> StorageDriver:
        """Дефолтная фабрика драйвера (без user_key).

        Используется, когда фабрика не внедрена из зависимостей (тесты,
        прямое использование). Расшифровать пароль аккаунта нечем — пароль
        оставляется пустым. Выбор класса выполняется единой фабрикой в
        `storage.factory.build_driver`.
        """
        return build_driver(
            account=account, password="", chunk_size=self.chunk_size,
            storage_timeouts=self.storage_timeouts,
            op_retries=self.op_retries, retry_delay=self.retry_delay,
        )

    def _encrypt_node_password(self, password: str) -> str:
        """Зашифровать ключ части файла перед записью в БД.

        Если master-ключ не задан — сохраняет ключ в открытом виде
        (обратная совместимость с прежним поведением).
        """
        if not self.master_key:
            return password
        return crypto.encrypt_node_password(password, self.master_key)

    def _decrypt_node_password(self, stored: str) -> str:
        """Расшифровать ключ части файла из БД.

        Сначала пробует расшифровать мастер-ключом (для новых записей).
        Если не выходит или master-ключ не задан — возвращает как есть
        (старые записи хранились в открытом виде).
        """
        if not self.master_key:
            return stored
        try:
            return crypto.decrypt_node_password(stored, self.master_key)
        except Exception:  # noqa: BLE001
            return stored

    @staticmethod
    def _chunk_aad(file_id: str, position: int) -> bytes:
        """AAD для аутентифицированного шифрования части (AES-256-GCM)."""
        return f"{file_id}:{position}".encode()

    def _encrypt_chunk(self, chunk: bytes, password: str, file_id: str, position: int) -> bytes:
        """Зашифровать часть файла (AES-256-GCM с AAD, привязанный к файлу и позиции)."""
        return crypto.encrypt_aead(chunk, password, self._chunk_aad(file_id, position))

    def _decrypt_chunk(self, payload: bytes, password: str, file_id: str, position: int) -> bytes:
        """Расшифровать часть файла.

        Новые записи — AES-256-GCM с AAD (file_id:position). Старые записи —
        AES-256-CFB без аутентификации и без AAD; они читаются насовсем
        (режим обнаруживается по магии GCM1).
        """
        if crypto.is_aead_payload(payload):
            return crypto.decrypt_aead(payload, password, self._chunk_aad(file_id, position))
        return crypto.decrypt_cfb(payload, password)

    def _enabled_accounts(self, user_id: int) -> list[Account]:
        accounts = [
            a
            for a in self.db.repos.accounts.list(user_id)
            if a.enabled and a.available is not False
        ]
        if not accounts:
            raise StorageError("Нет доступных учётных записей хранилищ")
        return accounts

    @staticmethod
    def _is_availability_failure(exc: BaseException) -> bool:
        """Считать ли ошибку признаком недоступности аккаунта.

        Сетевые/авторизационные сбои (недоступен хост, таймаут соединения,
        отказ в аутентификации) помечают аккаунт как `available=False`. Бизнес-
        ошибки хранилища (не сохранённая часть, конфликт пути и т.п.) не
        означают, что аккаунт недоступен, — их не засчитываем.
        """
        if isinstance(exc, (ConnectionError, OSError, TimeoutError)):
            return True
        if isinstance(exc, StorageError):
            msg = str(exc).lower()
            return any(
                token in msg
                for token in (
                    "не удалось подключиться",
                    "connection",
                    "timeout",
                    "timed out",
                    "auth",
                    "authentication",
                    "login",
                    "refused",
                    "недоступен",
                    "разрешить",
                )
            )
        return False

    def _mark_unavailable(
        self, account_id: int, user_id: int, error: BaseException
    ) -> None:
        """Пометить аккаунт недоступным (available=False) после сбоя.

        Вызывается при сетевом/авторизационном сбое во время загрузки/выгрузки.
        Работает на «лучших усилиях»: если пометка не удалась (например, БД
        кратко недоступна) — только логируем, операцию не ломаем.
        """
        try:
            self.db.repos.accounts.set_available(
                account_id, user_id, False, str(error)[:1024]
            )
        except Exception:  # noqa: BLE001
            log.warning(
                "Не удалось пометить аккаунт id=%s недоступным: %s",
                account_id, error,
            )

    @staticmethod
    def _replicas_for(replication: str, account_count: int) -> int:
        """Число копий (реплик) для каждой части при уровне репликации.

        "high" — копия на все включённые аккаунты.
        "medium" — на примерно четверть аккаунтов, но минимум на 1.
        "low" — без копий, 1 экземпляр.

        Число реплик не может превышать число доступных аккаунтов.
        """
        if replication == "high":
            return max(1, account_count)
        if replication == "medium":
            return max(1, (account_count + 3) // 4)
        return 1

    def _workers(self, units: int) -> int:
        """Разумное число потоков: не больше 16 и не больше числа частей."""
        return max(1, min(16, units))

    # -- Сохранение (потоковое, многопоточное) -----------------------------

    def store_stream(
        self,
        source,
        name: str,
        user_id: int,
        size: int | None = None,
        replication: str = "low",
        folder: str = "",
        progress_cb: Callable[[int], None] | None = None,
    ) -> int:
        """Сохранить поток байтов в децентрализованное хранилище.

        `source` — бинарный поток с методом `read(n)` (файл, SpooledTemporaryFile,
        BytesIO). Файл читается частями по `chunk_size`; каждая часть шифруется
        и отправляется в отдельном потоке. В памяти одновременно находится не
        более CHUNK_POOL_SIZE частей; при заполненном пуле отправляется
        произвольная часть из него, на место отправленной — следующая из
        потока, так что один чанк может пропускать несколько прочих.
        Порядок отправки не важен: части собираются по FileNode.position.

        `replication` — уровень репликации частей (high/medium/low). Если
        отличен от "low", каждая часть дублируется на несколько включённых
        аккаунтов (см. `_replicas_for`). `folder` — папка хранилища
        (пусто — корень); задаётся в FileItem.
        """
        accounts = self._enabled_accounts(user_id)
        checksum = hashlib.sha256()
        total = 0

        with self.db.session() as session:
            item = FileItem(
                user_id=user_id,
                name=name,
                size=size or 0,
                checksum="",
                replication=replication,
                folder=folder,
            )
            session.add(item)
            session.flush()
            file_id = item.id

        workers = self._workers(len(accounts) * 2)
        errors: list[BaseException] = []
        position = 0
        submitted = 0
        # Пул готовых к отправке частей (в памяти): если пул заполнен,
        # отправляется произвольная часть из него; на место отправленной —
        # следующая часть из потока. В конце потока пул опустошается.
        pool_chunks: list[tuple[bytes, int]] = []
        pending: dict[Future, int] = {}

        try:
            # Один авторизованный драйвер на аккаунт переиспользуется всеми
            # потоками — не нужно подключаться заново для каждой части.
            pool = self._new_driver_pool()
            try:
                with ThreadPoolExecutor(
                    max_workers=workers, thread_name_prefix="vfs-store"
                ) as pool_executor:
                    # Заполняем начальный пул частей.
                    while len(pool_chunks) < CHUNK_POOL_SIZE:
                        chunk = source.read(self.chunk_size)
                        if not chunk:
                            break
                        total += len(chunk)
                        checksum.update(chunk)
                        pool_chunks.append((chunk, position))
                        position += 1

                    while pool_chunks:
                        if errors:
                            break

                        # Ограничиваем число in-flight задач: ждём завершения
                        # хотя бы одной части перед повторной отправкой.
                        if len(pending) >= MAX_IN_FLIGHT:
                            done, _ = wait(pending, return_when=FIRST_COMPLETED)
                            for fut in done:
                                try:
                                    fut.result()
                                except BaseException as exc:  # noqa: BLE001
                                    errors.append(exc)
                                pending.pop(fut, None)

                        # Отправляем произвольную часть из пула.
                        idx = random.randrange(len(pool_chunks))
                        chunk, pos = pool_chunks.pop(idx)
                        submitted += 1
                        future = pool_executor.submit(
                            self._store_chunk,
                            chunk,
                            accounts,
                            pos,
                            file_id,
                            pool,
                            replication,
                            user_id,
                        )
                        pending[future] = pos
                        if progress_cb is not None:
                            progress_cb(submitted)

                        # На место отправленной части в пул — следующая
                        # часть из потока (в конце потока пул просто не восполняется).
                        chunk = source.read(self.chunk_size)
                        if chunk:
                            total += len(chunk)
                            checksum.update(chunk)
                            pool_chunks.append((chunk, position))
                            position += 1

                    # Дожидаемся оставшихся задач.
                    for fut in as_completed(pending):
                        try:
                            fut.result()
                        except BaseException as exc:  # noqa: BLE001
                            errors.append(exc)
            finally:
                pool.close()
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

        if errors:
            self._cleanup_failed_store(file_id, user_id)
            raise StorageError(
                f"Ошибка при сохранении файла: {errors[0]}"
            ) from errors[0]

        with self.db.session() as session:
            db_item = session.get(FileItem, file_id)
            if db_item is None:
                raise StorageError("Файл не сохранён")
            db_item.size = total
            db_item.checksum = checksum.hexdigest()

        log.info(
            "Сохранён файл id=%s user_id=%s размер=%s частей=%s потоков=%s",
            file_id, user_id, total, position, workers,
        )
        return file_id

    def _store_chunk(
        self,
        chunk: bytes,
        accounts: list[Account],
        position: int,
        file_id: str,
        pool,
        replication: str = "low",
        user_id: int | None = None,
    ) -> int:
        """Зашифровать и отправить часть, создав нужное число реплик.

        Драйвер берётся из пула авторизованных соединений (один на аккаунт)
        и переиспользуется для всех частей файла. Переподключение при
        неактуальном соединении выполняет сам драйвер (StorageDriver).
        Реплики на разных аккаунтах записываются **параллельно** (независимые
        блокировки драйверов и отдельные сессии БД), поэтому копии не ждут
        друг друга. Если не удалось записать достаточное число копий —
        StorageError.

        При replication="low" в каждый кандидат пишется не более одной копии
        (ведёт себя как раньше). При "high"/"medium" записывается `replicas`
        копий на разные аккаунты.
        """
        replicas = self._replicas_for(replication, len(accounts))
        # Стартовый аккаунт для позиции — сдвигаем, чтобы распределять части
        # по аккаунтам циклически, а не класть всё в первый.
        start = position % len(accounts)
        # Порядок кандидатов: от стартового сдвигаемся по кругу.
        candidates = [
            accounts[(start + i) % len(accounts)] for i in range(len(accounts))
        ][:replicas]
        # Реплики на разных аккаунтах пишутся параллельно (каждый аккаунт —
        # независимая блокировка драйвера и отдельная сессия БД). Это ускоряет
        # запись при replication=high/medium: копии не ждут друг друга.
        written = 0
        last_error: BaseException | None = None
        used_account_ids: set[int] = set()
        with ThreadPoolExecutor(
            max_workers=min(replicas, len(candidates)),
            thread_name_prefix="vfs-replica",
        ) as executor:
            futures = {
                executor.submit(
                    self._store_chunk_once,
                    chunk, account, position, file_id, pool, account.id, user_id,
                ): account
                for account in candidates
            }
            for fut in as_completed(futures):
                account = futures[fut]
                used_account_ids.add(account.id)
                try:
                    fut.result()
                    written += 1
                except BaseException as exc:  # noqa: BLE001
                    # Сломанный драйвер закрываем и выбрасываем из пула — при
                    # следующем get он будет создан заново.
                    pool.drop(account.id)
                    last_error = exc
                    log.warning(
                        "Не удалось сохранить копию части position=%s в аккаунт id=%s: %s",
                        position, account.id, exc,
                    )

        # Фолбэк: если записано меньше копий, чем нужно, добираем недостающие
        # СЛУЧАЙНЫМ запасным аккаунтом среди включённых, где этой части ещё нет.
        # Каждая попытка логируется в СУБД (UploadLog) для анализа таймаутов.
        remaining = replicas - written
        if remaining > 0:
            try:
                spare_candidates = [
                    a for a in accounts if a.id not in used_account_ids
                ]
                spare_candidates.sort(key=lambda a: random.random())
                for account in spare_candidates[:remaining]:
                    used_account_ids.add(account.id)
                    try:
                        self._store_chunk_once(
                            chunk, account, position, file_id, pool,
                            account.id, user_id, attempt=written + 1,
                        )
                        written += 1
                        if written >= replicas:
                            break
                    except BaseException as exc:  # noqa: BLE001
                        pool.drop(account.id)
                        last_error = exc
                        log.warning(
                            "Фолбэк: не удалось сохранить часть position=%s "
                            "в аккаунт id=%s: %s",
                            position, account.id, exc,
                        )
                if written < replicas:
                    raise StorageError(
                        f"Не удалось сохранить часть {position}: записано "
                        f"{written} из {replicas} копий"
                    ) from last_error
            except StorageError:
                raise
            except BaseException as exc:  # noqa: BLE001
                last_error = exc
                log.warning(
                    "Фолбэк для части position=%s прерван ошибкой: %s",
                    position, exc,
                )
                raise StorageError(
                    f"Не удалось сохранить часть {position}: записано "
                    f"{written} из {replicas} копий"
                ) from last_error
        return position

    def _store_chunk_once(
        self,
        chunk: bytes,
        account: Account,
        position: int,
        file_id: str,
        pool,
        account_id: int | None = None,
        user_id: int | None = None,
        attempt: int = 1,
    ) -> int:
        """Одна попытка: зашифровать и сохранить часть в указанный аккаунт.

        Каждая попытка (включая фолбэк-перевыбор) логируется в СУБД
        (UploadLog): драйвер, статус ok/fail, текст ошибки и длительность.
        Это даёт материал для анализа таймаутов и других проблем хранилищ.

        Порядок: сначала часть пишется во внешнее хранилище, затем создаётся
        запись FileNode в БД. Если запись в БД не удалась, ранее сохранённая
        remote-часть компенсируется (удаляется из хранилища), чтобы не
        оставалась «сирота» без записи в БД. Если и удаление не удалось,
        часть остаётся в хранилище (её подчистит фоновый сборщик мусора) —
        ошибка всё равно пробрасывается.
        """
        password = crypto.new_password()
        payload = self._encrypt_chunk(chunk, password, file_id, position)
        driver_name = getattr(account, "driver", "") or ""
        started = time.monotonic()
        if self._worker_active() and user_id is not None:
            # Транспорт через изолированный worker-процесс: он сохраняет уже
            # зашифрованный payload (крипто-модель и пароль части остаются
            # здесь). `lock`/`driver` в worker-ветке не используются.
            try:
                remote_id = str(self.chunk_worker.dispatch(
                    OP_STORE_CHUNK,
                    {
                        "user_id": user_id,
                        "account_id": account.id,
                        "payload": payload,
                        "password": self._worker_password(account.id, user_id),
                    },
                )["remote_id"])
            except BaseException as exc:
                self._log_store_failure(
                    user_id, file_id, position, account_id or account.id,
                    driver_name, attempt, exc, started,
                )
                raise
        else:
            driver, lock = pool.get(account)
            try:
                with lock:
                    remote_id = driver.store(payload)
            except BaseException as exc:
                self._log_store_failure(
                    user_id, file_id, position, account_id or account.id,
                    driver_name, attempt, exc, started,
                )
                raise
        duration_ms = int((time.monotonic() - started) * 1000)
        try:
            self._add_file_node(
                file_id, account.id, remote_id, password,
                hashlib.sha256(chunk).hexdigest(), position,
            )
        except BaseException:
            # Часть уже записана во внешнее хранилище, а запись в БД не
            # удалась — компенсируем: пробуем удалить remote-часть.
            try:
                self._purge_remote(account, remote_id, user_id)
            except Exception:  # noqa: BLE001
                log.warning(
                    "Не удалось откатить remote-часть %s аккаунта id=%s "
                    "после ошибки записи FileNode (position=%s)",
                    remote_id, account.id, position,
                )
            if user_id is not None:
                self._log_attempt(
                    user_id, file_id, position, account_id or account.id,
                    driver_name, "fail", attempt,
                    "Ошибка записи FileNode в БД", duration_ms,
                )
            raise
        else:
            if user_id is not None:
                self._log_attempt(
                    user_id, file_id, position, account_id or account.id,
                    driver_name, "ok", attempt, "", duration_ms,
                )
        return position

    def _log_attempt(
        self,
        user_id: int,
        file_id: str,
        position: int,
        account_id: int | None,
        driver: str,
        status: str,
        attempt: int,
        error: str,
        duration_ms: int,
    ) -> None:
        """Записать попытку сохранения части в журнал (best-effort)."""
        try:
            self.db.repos.nodes.record_upload_log(
                user_id=user_id,
                file_item_id=file_id,
                position=position,
                account_id=account_id,
                driver=driver,
                status=status,
                attempt=attempt,
                error=error,
                duration_ms=duration_ms,
            )
        except Exception:  # noqa: BLE001
            log.warning(
                "Не удалось записать лог загрузки части position=%s: %s",
                position,
                driver,
            )

    def _log_store_failure(
        self,
        user_id: int | None,
        file_id: str,
        position: int,
        account_id: int | None,
        driver_name: str,
        attempt: int,
        exc: BaseException,
        started: float,
    ) -> None:
        """Зафиксировать неудачную попытку сохранения части (лог + метка).

        Общий хвост обеих веток `_store_chunk_once` (worker и inline): пишет
        запись в журнал попыток и, если сбой похож на недоступность хранилища,
        помечает аккаунт недоступным.
        """
        duration_ms = int((time.monotonic() - started) * 1000)
        if user_id is not None:
            self._log_attempt(
                user_id, file_id, position, account_id,
                driver_name, "fail", attempt, str(exc), duration_ms,
            )
            if self._is_availability_failure(exc):
                self._mark_unavailable(account_id, user_id, exc)

    def _cleanup_failed_store(self, file_id: str, user_id: int) -> None:
        """Best-effort очистка при неудачном сохранении: удалить remote-части и FileItem."""
        try:
            nodes = self.db.repos.nodes.for_file(file_id, user_id)
            self._purge_nodes(nodes, user_id, ignore_errors=True)
            with self.db.session() as session:
                item = session.get(FileItem, file_id)
                if item is not None:
                    session.delete(item)
        except Exception:  # noqa: BLE001
            log.warning("Не удалось очистить файл id=%s после ошибки", file_id)

    # -- Чтение (потоковое, многопоточное) ---------------------------------

    def fetch_parts_stream(
        self, file_id: str, user_id: int
    ) -> Iterator[bytes]:
        """Потоково отдать части файла по порядку.

        1. Сначала в одной транзакции узнаётся общее количество позиций
           (FileItem + FileNode, сгруппированных по position).
        2. Части скачиваются и расшифровываются многопоточно в отдельную
           временную папку: каждая позиция пишется в свой пронумерованный
           временный файл (part-NNNNNNNN). Если на позицию приходится
           несколько реплик, скачивается первая успешная.
        3. Генератор получает результат позиции из очереди `ready`
           (событийно, без опроса диска) строго по порядку, отдаёт
           содержимое файла (как в STDOUT) и удаляет файл.
        4. По мере отдачи частей накапливается SHA-256; после отдачи всех
           частей он сверяется с `FileItem.checksum` (если задана) — при
           расхождении выбрасывается StorageError (повреждённые данные).
        5. При первой же ошибке любой из задач генератор немедленно
           останавливается и выбрасывает StorageError; временная папка
           удаляется целиком.

        Каждая часть хранится в памяти только в момент отдачи.
        """
        item, nodes = self.db.repos.nodes.with_file(file_id, user_id)
        if item is None:
            raise StorageError(f"Файл не найден: id={file_id}")
        if not nodes:
            raise StorageError(f"У файла нет частей: id={file_id}")

        # Группируем узлы по позиции — на позицию может быть несколько реплик.
        nodes_by_position: dict[int, list[FileNode]] = {}
        for node in nodes:
            nodes_by_position.setdefault(node.position, []).append(node)
        total_positions = max(nodes_by_position) + 1

        tmp_dir = Path(tempfile.mkdtemp(prefix=f"vfs-parts-{file_id}-"))
        pool = self._new_driver_pool()
        # Очередь для событийной (без busy-wait) координации: рабочие потоки
        # кладут (position, путь) или (position, исключение); генератор ждёт
        # результат нужной позиции через блокирующий get, а не опрос диска.
        ready: queue.Queue[tuple[int, Path | BaseException]] = queue.Queue()
        try:
            # Разные аккаунты, задействованные в файле (для числа потоков).
            distinct_accounts = {n.account_id for n in nodes}
            workers = self._workers(
                min(total_positions, len(distinct_accounts) * 2)
            )
            # Один авторизованный драйвер на аккаунт переиспользуется всеми
            # потоками — не нужно подключаться заново для каждой части.
            with ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="vfs-fetch"
            ) as executor:
                futures = {
                    executor.submit(
                        self._fetch_position_to_file,
                        position,
                        replicas,
                        user_id,
                        tmp_dir,
                        pool,
                        ready,
                    ): position
                    for position, replicas in nodes_by_position.items()
                }
                # Отдаём части строго по порядку позиций. Работники кладут в
                # очередь `ready` результат в порядке завершения (не в порядке
                # позиций), поэтому здесь копим готовые результаты и отдаём
                # подряд идущие позиции, начиная с текущей `next_pos`. Это
                # гарантирует корректный порядок байтов файла независимо от
                # того, в каком порядке завершились параллельные задачи.
                hasher = hashlib.sha256()
                received: dict[int, Path] = {}
                next_pos = 0
                remaining = total_positions
                while remaining > 0:
                    position, result = ready.get()
                    if isinstance(result, BaseException):
                        raise StorageError(
                            f"Ошибка при скачивании файла: {result}"
                        ) from result
                    received[position] = result
                    while next_pos in received:
                        part_path = received.pop(next_pos)
                        with part_path.open("rb") as pf:
                            data = pf.read()
                            hasher.update(data)
                            yield data
                        part_path.unlink(missing_ok=True)
                        next_pos += 1
                        remaining -= 1
                # Проверка контрольной суммы восстановленного файла (SHA-256).
                # Если она задана и не совпадает — данные повреждены.
                actual = hasher.hexdigest()
                if item.checksum and actual != item.checksum:
                    raise StorageError(
                        f"Контрольная сумма файла не совпадает "
                        f"(ожидалось {item.checksum}, получено {actual})"
                    )
                # Проверяем ошибки оставшихся задач (если были сверх очереди).
                for fut in as_completed(list(futures)):
                    exc = fut.exception()
                    if exc is not None:
                        raise StorageError(
                            f"Ошибка при скачивании файла: {exc}"
                        ) from exc
        finally:
            pool.close()
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def _fetch_position_to_file(
        self,
        position: int,
        replicas: list[FileNode],
        user_id: int,
        tmp_dir: Path,
        pool_get,
        ready: queue.Queue,
    ) -> int:
        """Скачать и расшифровать позицию в пронумерованный временный файл.

        Если на позицию приходится несколько реплик (FileNode), пробуем
        скачать из каждой, пока одна не удастся. При неудаче всех — ошибка.
        Результат (путь к готовому файлу или исключение) кладётся в очередь
        `ready`, которую читает генератор (событийная координация без
        опроса диска). Возвращает position.
        """
        last_error: BaseException | None = None
        try:
            for node in replicas:
                account = self.db.repos.accounts.get(node.account_id, user_id)
                if account is None:
                    last_error = StorageError(
                        f"Аккаунт не найден: id={node.account_id}"
                    )
                    continue
                try:
                    part_path = self._fetch_node_to_file(
                        node, account, tmp_dir, pool_get, user_id
                    )
                    ready.put((position, part_path))
                    return node.position
                except BaseException as exc:  # noqa: BLE001
                    # Сломанный драйвер закрываем и выбрасываем из пула — при
                    # следующем get он будет создан заново.
                    pool_get.drop(account.id)
                    if self._is_availability_failure(exc):
                        self._mark_unavailable(account.id, user_id, exc)
                    last_error = exc
            raise StorageError(
                f"Не удалось скачать часть {position}: {last_error}"
            ) from last_error
        except BaseException as exc:
            ready.put((position, exc))
            raise

    def _fetch_node_to_file(
        self, node: FileNode, account: Account, tmp_dir: Path, pool_get,
        user_id: int = 0,
    ) -> Path:
        """Скачать и расшифровать одну реплику части в временный файл.

        Возвращает путь к готовому файлу части. При активном worker-процессе
        скачивание ciphertext выполняется через него (транспорт), расшифровка
        — здесь (`_decrypt_node_password` + `_decrypt_chunk`): крипто-модель
        и ключ части остаются в основном процессе.
        """
        if self._worker_active() and user_id:
            result = self.chunk_worker.dispatch(
                OP_FETCH_CHUNK,
                {
                    "user_id": user_id,
                    "account_id": account.id,
                    "remote_id": node.remote_id,
                    "password": self._worker_password(account.id, user_id),
                },
            )
            payload = _to_bytes(result["data"])
        else:
            driver, lock = pool_get.get(account)
            with lock:
                payload = driver.fetch(node.remote_id)
        node_password = self._decrypt_node_password(node.password)
        data = self._decrypt_chunk(
            payload, node_password, node.file_item_id, node.position
        )

        part_path = tmp_dir / f"part-{node.position:08d}"
        with part_path.open("wb") as pf:
            pf.write(data)
        return part_path

    # -- Удаление ---------------------------------------------------------

    def purge(self, file_id: str, user_id: int) -> None:
        item = self.db.repos.files.get(file_id, user_id)
        if item is None:
            raise StorageError(f"Файл не найден: id={file_id}")

        nodes = self.db.repos.nodes.for_file(file_id, user_id)
        if self._worker_active():
            # Удаление частей через изолированный worker-процесс (по одному
            # аккаунту на команду; worker сам строит драйвер с прокси).
            for node in nodes:
                account = self.db.repos.accounts.get(node.account_id, user_id)
                if account is None:
                    continue
                self.chunk_worker.dispatch(
                    OP_PURGE_CHUNK,
                    {
                        "user_id": user_id,
                        "account_id": account.id,
                        "remote_id": node.remote_id,
                        "password": self._worker_password(account.id, user_id),
                    },
                )
        else:
            self._purge_nodes(nodes, user_id)

        with self.db.session() as session:
            item = session.get(FileItem, file_id)
            if item is not None and item.user_id == user_id:
                session.delete(item)
        log.info("Удалён файл id=%s user_id=%s", file_id, user_id)

    def destroy_account(self, account_id: int, user_id: int) -> int:
        """Уничтожить все части, размещённые в аккаунте пользователя.

        Вызывается при удалении последнего доступного аккаунта, когда
        переносить части некуда: все реплики затронутых файлов (в том числе
        в других аккаунтах, если данные были продублированы) удаляются
        физически, сами файлы — безвозвратно становятся недоступны.

        Возвращает количество уничтоженных файлов.
        """
        account = self.db.repos.accounts.get(account_id, user_id)
        if account is None:
            raise StorageError(f"Аккаунт не найден: id={account_id}")

        items = self.db.repos.nodes.file_items_in_account(account_id, user_id)
        for item in items:
            self.purge(item.id, user_id)
        return len(items)

    # -- Перенос частей ---------------------------------------------------

    def migrate_account(self, account_id: int, user_id: int) -> int:
        """Перенести все части файлов из удаляемого аккаунта в другие.

        Для каждой части данные читаются из старого аккаунта, шифруются
        заново (новый случайный пароль) и сохраняются в наименее загруженный
        доступный аккаунт пользователя: цели упорядочиваются по наименьшему
        числу сохранённых частей (балансировка по ёмкости), среди одинаково
        свободных — случайный порядок. Старая часть удаляется после успешной
        записи.

        Возвращает количество перенесённых частей.
        """
        account = self.db.repos.accounts.get(account_id, user_id)
        if account is None:
            raise StorageError(f"Аккаунт не найден: id={account_id}")

        nodes = self.db.repos.nodes.for_account(account_id, user_id)
        if not nodes:
            return 0

        targets = [
            a for a in self.db.repos.accounts.list_except(user_id, account_id) if a.enabled
        ]
        if not targets:
            raise StorageError(
                "Нет других доступных аккаунтов для переноса частей файлов"
            )

        source_driver = self._driver_factory(account).prepare()
        target_drivers: dict[int, StorageDriver] = {}
        moved = 0
        try:
            # Текущая «заполненность» целевых аккаунтов числом сохранённых
            # частей. Обновляется на лету по мере переноса, чтобы выбирать
            # наименее загруженный аккаунт (без N обращений к БД).
            target_load = {
                t.id: self.db.repos.accounts.count_nodes(t.id) for t in targets
            }

            for node in nodes:
                # Упорядочиваем цели по наименьшему числу сохранённых частей
                # (балансируем по ёмкости); среди одинаково свободных —
                # случайный порядок (random), чтобы не зацикливаться на одном.
                targets.sort(
                    key=lambda t: (target_load.get(t.id, 0), random.random())
                )
                target = targets[0]

                driver = target_drivers.get(target.id)
                if driver is None:
                    driver = self._driver_factory(target).prepare()
                    target_drivers[target.id] = driver

                # Читаем источник, расшифровываем и проверяем целостность.
                data = self._fetch_decrypt_verify(source_driver, node)
                password = crypto.new_password()
                new_payload = self._encrypt_chunk(
                    data, password, node.file_item_id, node.position
                )
                new_remote_id = driver.store(new_payload)
                try:
                    source_driver.purge(node.remote_id)
                except Exception:  # noqa: BLE001
                    # Старую часть не удалось удалить — оставляем запись в БД
                    # указывающей на неё, чтобы не потерять данные.
                    continue

                with self.db.session() as session:
                    db_node = session.get(FileNode, node.id)
                    if db_node is not None:
                        db_node.account_id = target.id
                        db_node.remote_id = new_remote_id
                        db_node.password = self._encrypt_node_password(password)
                # Увеличиваем счётчик загрузки цели после успешного переноса.
                target_load[target.id] = target_load.get(target.id, 0) + 1
                moved += 1
        finally:
            source_driver.finish()
            for driver in target_drivers.values():
                try:
                    driver.finish()
                except Exception:  # noqa: BLE001
                    pass

        if moved < len(nodes):
            raise StorageError(
                f"Перенесено только {moved} из {len(nodes)} частей — "
                "аккаунт не удалён, повторите попытку"
            )
        log.info(
            "Перенесено частей: %s из аккаунта id=%s user_id=%s",
            moved, account_id, user_id,
        )
        return moved

    # -- Повышение уровня репликации --------------------------------------

    def replicate_file(self, file_id: str, user_id: int, level: str) -> int:
        """Повысить уровень репликации существующего файла (добавить копии).

        Для каждой части файла сравнивается желаемое число копий для нового
        уровня (`_replicas_for`) с фактическим числом реплик на разных
        аккаунтах. Недостающие копии дописываются на включённые аккаунты,
        на которых этой части ещё нет (наименее загруженные — сначала).
        Существующие копии не трогаются; понижение уровня не выполняется.

        Возвращает количество добавленных копий частей.
        """
        if level not in ("low", "medium", "high"):
            raise StorageError(
                f"Некорректный уровень репликации: {level}"
            )
        item, nodes = self.db.repos.nodes.with_file(file_id, user_id)
        if item is None:
            raise StorageError(f"Файл не найден: id={file_id}")
        if not nodes:
            raise StorageError(f"У файла нет частей: id={file_id}")

        accounts = self._enabled_accounts(user_id)
        desired = self._replicas_for(level, len(accounts))

        # Текущее число копий: минимальное по позициям. Если файл уже
        # отреплицирован на нужный уровень — ничего не делаем.
        current_by_pos: dict[int, int] = {}
        for node in nodes:
            current_by_pos[node.position] = current_by_pos.get(node.position, 0) + 1
        current = max(current_by_pos.values(), default=1)
        if desired <= current:
            log.info(
                "Файл id=%s user_id=%s уже на уровне %s (копий %s), "
                "репликация не требуется",
                file_id, user_id, level, current,
            )
            return 0

        # Для каждой позиции: какие аккаунты уже имеют часть.
        positions: dict[int, list[FileNode]] = {}
        for node in nodes:
            positions.setdefault(node.position, []).append(node)
        accounts_used: dict[int, set[int]] = {
            pos: {n.account_id for n in replicas}
            for pos, replicas in positions.items()
        }

        pool = self._new_driver_pool()
        added = 0
        try:
            for position in sorted(positions):
                need = desired - len(positions[position])
                if need <= 0:
                    continue
                # Кандидаты: аккаунты, где этой части ещё нет, среди
                # включённых. Упорядочиваем по наименьшей загрузке.
                candidates = [
                    a for a in accounts if a.id not in accounts_used[position]
                ]
                load = {
                    a.id: self.db.repos.accounts.count_nodes(a.id) for a in candidates
                }
                candidates.sort(key=lambda a: (load.get(a.id, 0), random.random()))
                take = candidates[:need]
                if not take:
                    continue

                # Источник: существующая реплика части (для данных и проверки).
                source_account = self.db.repos.accounts.get(
                    positions[position][0].account_id, user_id
                )
                if source_account is None:
                    raise StorageError(
                        f"Аккаунт источника части {position} не найден"
                    )
                source_driver, source_lock = pool.get(source_account)
                src_node = positions[position][0]
                with source_lock:
                    data = self._fetch_decrypt_verify(source_driver, src_node)

                for account in take:
                    driver, lock = pool.get(account)
                    password = crypto.new_password()
                    new_payload = self._encrypt_chunk(
                        data, password, file_id, position
                    )
                    with lock:
                        remote_id = driver.store(new_payload)
                    self._add_file_node(
                        file_id, account.id, remote_id, password,
                        src_node.checksum, position,
                    )
                    accounts_used[position].add(account.id)
                    added += 1
        finally:
            pool.close()

        # Обновляем уровень репликации файла (только вверх).
        if added:
            self._set_replication(file_id, user_id, level)
        log.info(
            "Повышен уровень репликации файла id=%s до %s, добавлено копий: %s",
            file_id, level, added,
        )
        return added

    # -- Понижение уровня репликации --------------------------------------

    def dereplicate_file(self, file_id: str, user_id: int, level: str) -> int:
        """Понизить уровень репликации существующего файла (убрать лишние копии).

        Для каждой части файла число реплик сокращается до желаемого для
        нового уровня (`_replicas_for`). Лишние копии (сверх желаемого)
        удаляются из внешних хранилищ и их записи `FileNode` из БД.
        На каждую позицию всегда остаётся минимум 1 копия — данные файла не
        теряются; если текущий уровень уже <= желаемого, ничего не делается.

        Для удаления выбираются копии с **наиболее** загруженных аккаунтов
        (данные лучше равномерно распределять на другие хранилища).

        Возвращает количество удалённых копий частей.
        """
        if level not in ("low", "medium", "high"):
            raise StorageError(f"Некорректный уровень репликации: {level}")
        item, nodes = self.db.repos.nodes.with_file(file_id, user_id)
        if item is None:
            raise StorageError(f"Файл не найден: id={file_id}")
        if not nodes:
            raise StorageError(f"У файла нет частей: id={file_id}")

        accounts = self._enabled_accounts(user_id)
        desired = max(1, self._replicas_for(level, len(accounts)))

        # Позиции и их реплики.
        positions: dict[int, list[FileNode]] = {}
        for node in nodes:
            positions.setdefault(node.position, []).append(node)

        # Если во всех позициях уже <= desired копий — понижать нечего.
        if all(len(replicas) <= desired for replicas in positions.values()):
            log.info(
                "Файл id=%s уже на уровне %s — понижение не требуется",
                file_id, level,
            )
            return 0

        pool = self._new_driver_pool()
        removed = 0
        try:
            # Загрузка аккаунтов (число сохранённых частей) — для выбора
            # аккаунтов, с которых убирать копии.
            load = {
                a.id: self.db.repos.accounts.count_nodes(a.id) for a in accounts
            }

            for position, replicas in positions.items():
                excess = len(replicas) - desired
                if excess <= 0:
                    continue
                # Сортируем реплики по загрузке их аккаунта по убыванию:
                # удаляем с наиболее заполненных хранилищ.
                candidates = sorted(
                    replicas,
                    key=lambda n: (load.get(n.account_id, 0), random.random()),
                    reverse=True,
                )
                for node in candidates[:excess]:
                    account = self.db.repos.accounts.get(node.account_id, user_id)
                    if account is None:
                        continue
                    driver, lock = pool.get(account)
                    try:
                        with lock:
                            driver.purge(node.remote_id)
                    except BaseException:  # noqa: BLE001
                        # Не удалось удалить remote-часть — пропускаем
                        # (запись в БД не трогаем, чтобы не терять данные).
                        log.warning(
                            "Не удалось удалить копию части position=%s "
                            "аккаунта id=%s: %s",
                            position, node.account_id, node.remote_id,
                        )
                        continue
                    with self.db.session() as session:
                        db_node = session.get(FileNode, node.id)
                        if db_node is not None:
                            session.delete(db_node)
                    load[node.account_id] = max(0, load.get(node.account_id, 0) - 1)
                    removed += 1
        finally:
            pool.close()

        # Обновляем уровень репликации файла.
        if removed:
            self._set_replication(file_id, user_id, level)
        log.info(
            "Понижен уровень репликации файла id=%s до %s, удалено копий: %s",
            file_id, level, removed,
        )
        return removed
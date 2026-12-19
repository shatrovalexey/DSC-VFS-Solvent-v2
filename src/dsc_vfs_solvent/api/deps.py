"""Dependency Injection: доступ к общим компонентам приложения."""

from __future__ import annotations

import asyncio
import hashlib
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from dsc_vfs_solvent import auth, crypto, ratelimit
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.keyring import UserKeyError, UserKeyStore
from dsc_vfs_solvent.keyring_server import KeyRingClient
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import Account, User
from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.storage.base import StorageDriver, StorageError
from dsc_vfs_solvent.storage.factory import build_driver
from dsc_vfs_solvent.storage.manager import DriverCache, StorageManager
from dsc_vfs_solvent.storage.proxy_transport import ProxyTransport
from dsc_vfs_solvent.storage.worker import ChunkWorkerClient

_bearer = HTTPBearer(auto_error=False)

log = get_logger(__name__)


def get_app_settings() -> AppSettings:
    return AppSettings.load()


SettingsDep = Annotated[AppSettings, Depends(get_app_settings)]


def get_db(settings: SettingsDep) -> Database:
    return app_state.db


def get_user_key_store(settings: SettingsDep) -> UserKeyStore:
    settings.ensure_rsa_keys()
    return UserKeyStore(
        private_key_pem=settings.rsa_private_pem,
        public_key_pem=settings.rsa_public_pem,
    )


def _optional_user_key(
    current_user: CurrentUser,
    store: Annotated[UserKeyStore, Depends(get_user_key_store)],
    x_vfs_key: Annotated[str | None, Header()] = None,
) -> str | None:
    """Ключ пользователя, если он уже есть в кэше или передан в заголовке."""
    key = store.get(current_user.id)
    if key is not None:
        return key
    if x_vfs_key:
        try:
            store.receive(current_user.id, x_vfs_key)
            return store.get(current_user.id)
        except UserKeyError:
            return None
    return None


def _retry_params(settings: AppSettings) -> tuple[int, float]:
    sr = settings.storage_retries or {}
    return max(0, int(sr.get("attempts", 3))), max(0.0, float(sr.get("delay", 1.0)))


def _make_driver_factory(
    settings: AppSettings, user_key: str | None
) -> Callable[[Account], StorageDriver]:
    """Фабрика драйверов хранилища для конкретного пользователя.

    Создаёт драйвер нужного типа для аккаунта, расшифровывая его пароль
    ключом пользователя (user_key). Менеджер и кэш драйверов не знают о
    user_key — изоляция слоя БД от хранилищ.
    """
    op_retries, retry_delay = _retry_params(settings)
    proxy_url = settings.proxy_nginx_url

    def factory(account: Account) -> StorageDriver:
        password = ""
        if account.password_cipher:
            if not user_key:
                raise StorageError(
                    "Отсутствует ключ пользователя для расшифровки пароля аккаунта"
                )
            password = crypto.decrypt_account_password(
                account.password_cipher, user_key
            )
        return build_driver(
            account, password, settings.chunk_size, settings.storage_timeouts,
            op_retries=op_retries, retry_delay=retry_delay, proxy_url=proxy_url,
        )

    return factory


def _make_public_driver_factory(
    settings: AppSettings, passwords: dict[int, str]
) -> Callable[[Account], StorageDriver]:
    """Фабрика драйверов для публичного скачивания по ссылке.

    Пароли аккаунтов (account_id → расшифрованный пароль) берутся из
    словаря `passwords`, зашифрованного в ссылке серверным master-ключом.
    Анонимный запрос не имеет user_key, поэтому пароли восстанавливаются
    из снимка, снятого владельцем при создании ссылки.
    """

    op_retries, retry_delay = _retry_params(settings)
    proxy_url = settings.proxy_nginx_url

    def factory(account: Account) -> StorageDriver:
        password = passwords.get(account.id, "")
        return build_driver(
            account, password, settings.chunk_size, settings.storage_timeouts,
            op_retries=op_retries, retry_delay=retry_delay, proxy_url=proxy_url,
        )

    return factory


def get_storage_manager(
    settings: SettingsDep,
    db: Annotated[Database, Depends(get_db)],
    user_key: Annotated[str | None, Depends(_optional_user_key)] = None,
) -> StorageManager:
    return build_storage_manager(settings, db, user_key)


def build_storage_manager(
    settings: AppSettings, db: Database, user_key: str | None
) -> StorageManager:
    """Построить StorageManager для пользователя без HTTP-контекста.

    Используется и в DI (`get_storage_manager`), и в фоновых задачах,
    где `user_key` захватывается в момент приёма запроса и пробрасывается
    явно (в HTTP-контексте его нет).
    """
    cache_key = (
        "user:" + hashlib.sha256(user_key.encode("utf-8")).hexdigest()
        if user_key
        else "anonymous"
    )
    cache = app_state.driver_caches.get(cache_key)
    op_retries, retry_delay = _retry_params(settings)
    factory = _make_driver_factory(settings, user_key)
    if cache is None:
        # Фабрика драйверов: расшифровывает пароль аккаунта ключом пользователя
        # и возвращает экземпляр нужного драйвера. Менеджер и кэш не знают
        # о user_key — изоляция слоя БД от хранилищ.
        cache = DriverCache(factory)
        app_state.driver_caches[cache_key] = cache
    return StorageManager(
        db=db,
        chunk_size=settings.chunk_size,
        driver_factory=factory,
        driver_cache=cache,
        master_key=settings.master_key,
        storage_timeouts=settings.storage_timeouts,
        op_retries=op_retries,
        retry_delay=retry_delay,
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    db: Annotated[Database, Depends(get_db)],
) -> User:
    """Извлечь текущего пользователя из Bearer-токена."""
    token = credentials.credentials if credentials else None
    try:
        if not token:
            raise auth.AuthError("Не авторизован")
        user = db.get_user_by_token_hash(auth.hash_token(token))
        if user is None:
            raise auth.AuthError("Недействительный токен")
        return user
    except auth.AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


CurrentUser = Annotated[User, Depends(get_current_user)]


def get_current_user_key(
    current_user: CurrentUser,
    store: Annotated[UserKeyStore, Depends(get_user_key_store)],
    x_vfs_key: Annotated[str | None, Header()] = None,
) -> str:
    """Вернуть ключ пользователя (из кэша или заголовка X-VFS-Key).

    Заголовок `X-VFS-Key` содержит user_key, зашифрованный открытым
    ключом сервера (RSA-OAEP). Ключ никогда не сохраняется в БД.
    """
    key = store.get(current_user.id)
    if key is not None:
        return key
    if not x_vfs_key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Требуется заголовок X-VFS-Key (ключ пользователя)",
        )
    try:
        store.receive(current_user.id, x_vfs_key)
    except UserKeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    key = store.get(current_user.id)
    if key is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Не удалось получить ключ пользователя",
        )
    return key


CurrentUserKey = Annotated[str, Depends(get_current_user_key)]


def require_admin_user(current_user: CurrentUser) -> User:
    """Текущий пользователь должен быть администратором."""
    try:
        auth.require_admin(current_user)
    except auth.AuthError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    return current_user


AdminUser = Annotated[User, Depends(require_admin_user)]


class _AppState:
    def __init__(self) -> None:
        self.settings: AppSettings | None = None
        self.db: Database | None = None
        # Кэш драйверов хранилищ, раздельный по пользователю (по хэшу user_key).
        self.driver_caches: dict[str, DriverCache] = {}
        # Прокси-транспорт («Ворота») — ОБЩИЙ для всех пользователей.
        self.proxy_transport: ProxyTransport | None = None
        # Изолированный worker-процесс для операций с частями файлов.
        self.chunk_worker: ChunkWorkerClient | None = None
        # Изолированный key-ring-процесс: хранитель user_key и расшифровки паролей.
        self.keyring_client: KeyRingClient | None = None
        # Ограниченный пул потоков для фоновых задач загрузки файлов.
        # Ограничивает число параллельных воркеров (см. upload_workers),
        # чтобы не исчерпать пул соединений к БД и хранилищам.
        self.upload_executor: ThreadPoolExecutor | None = None
        # Ограничитель частоты запросов к эндпоинтам аутентификации.
        self.auth_limiter: ratelimit.RateLimiter | None = None
        # Брокер событий прогресса фоновых загрузок (для SSE-потока).
        self.upload_events: UploadEventBroker | None = None
        # Число активных «тяжёлых» файловых операций на пользователя
        # (replicate/dereplicate/migrate) + блокировка доступа.
        self.active_ops: dict[int, int] = {}
        self.ops_lock = threading.Lock()


app_state = _AppState()


class UploadEventBroker:
    """Событийный брокер прогресса загрузки для SSE-потока.

    Фоновый воркер загрузки (обычный поток) публикует события прогресса; для
    каждого `task_id` подписчики (SSE-генераторы, выполняемые в main event
    loop FastAPI) получают их через собственную `asyncio.Queue`.

    Главное требование — потокобезопасная публикация из фонового потока:
    при подписке (`subscribe`, вызывается в async-контексте) запоминается
    event loop, в котором крутится очередь; при публикации используется
    `loop.call_soon_threadsafe`, чтобы доставить событие в правильный поток.
    """

    def __init__(self) -> None:
        # task_id -> {(loop, queue)}
        self._subs: dict[int, set[tuple[asyncio.AbstractEventLoop, asyncio.Queue]]] = {}
        self._lock = threading.Lock()

    def subscribe(self, task_id: int) -> asyncio.Queue:
        """Создать очередь событий для task_id для текущего (async) потока."""
        queue: asyncio.Queue = asyncio.Queue()
        loop = asyncio.get_running_loop()
        with self._lock:
            self._subs.setdefault(task_id, set()).add((loop, queue))
        return queue

    def unsubscribe(self, task_id: int, queue: asyncio.Queue) -> None:
        """Убрать очередь подписчика; при пустом наборе — удалить ключ task_id."""
        with self._lock:
            subs = self._subs.get(task_id)
            if subs is None:
                return
            subs = {(loop, q) for (loop, q) in subs if q is not queue}
            if subs:
                self._subs[task_id] = subs
            else:
                self._subs.pop(task_id, None)

    def publish(self, task_id: int, payload: dict) -> None:
        """Опубликовать событие всем подписчикам task_id (потокобезопасно).

        Вызывается из фонового потока загрузки. Для каждого подписчика
        планирует `queue.put_nowait` в event loop, которому принадлежит
        очередь (через `call_soon_threadsafe`).
        """
        with self._lock:
            subs = list(self._subs.get(task_id, set()))
        for loop, queue in subs:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, payload)
            except RuntimeError:
                # Loop уже закрыт (клиент отключился / приложение останавливается).
                log.debug("SSE: loop закрыт, событие не доставлено task_id=%s", task_id)


def get_upload_event_broker() -> UploadEventBroker:
    """Вернуть общий брокер событий загрузки (создаёт при первом обращении)."""
    if app_state.upload_events is None:
        app_state.upload_events = UploadEventBroker()
    return app_state.upload_events


def try_acquire_op_slot(user_id: int, limit: int) -> bool:
    """Захватить слот активной операции пользователя, если есть место.

    Возвращает True, если слот занят (активный count < limit), иначе False.
    Вызывается в начале «тяжёлой» файловой операции (репликация/перенос);
    слот освобождается через `release_op_slot`.
    """
    with app_state.ops_lock:
        count = app_state.active_ops.get(user_id, 0)
        if count >= max(1, limit):
            return False
        app_state.active_ops[user_id] = count + 1
        return True


def get_proxy_transport(settings: SettingsDep) -> ProxyTransport:
    """Вернуть общий прокси-транспорт (создаёт при первом обращении).

    Один экземпляр на всё приложение (см. _AppState.proxy_transport): пул
    прокси-соединений общий для всех пользователей, чтобы не плодить туннели
    к одному и тому же прокси под каждым пользователем (тысячи пользователей
    иначе открыли бы тысячи дублирующих соединений).
    """
    if app_state.proxy_transport is None:
        app_state.proxy_transport = ProxyTransport(
            gateway_url=settings.proxy_gateway_url,
            pool_size=settings.proxy_pool_size,
            max_connections=settings.proxy_max_connections,
            ttl=settings.proxy_connect_ttl,
            bypass=_proxy_bypass(settings.proxy_bypass),
            mode=settings.proxy_mode,
        )
    return app_state.proxy_transport


def _proxy_bypass(value: str) -> list[str]:
    """Разобрать строку исключений прокси (через запятую) в список."""
    if not value:
        return []
    return [p.strip() for p in value.split(",") if p.strip()]


def get_chunk_worker() -> ChunkWorkerClient | None:
    """Вернуть изолированный worker-процесс для операций с частями файлов.

    Создаётся и запускается в `bootstrap` при `settings.worker_enabled`; здесь
    возвращается общий экземпляр (или None, если worker выключен).
    """
    return app_state.chunk_worker


def get_keyring_client() -> KeyRingClient | None:
    """Вернуть key-ring-процесс (хранитель ключей) или None, если он выключен.

    Создаётся и запускается в `bootstrap` при `settings.keyring_enabled`.
    Позволяет расшифровать пароль аккаунта без передачи `user_key` в основной
    процесс или worker: наружу отдаётся только расшифрованный пароль.
    """
    return app_state.keyring_client


def release_op_slot(user_id: int) -> None:
    """Освободить слот активной операции пользователя."""
    with app_state.ops_lock:
        count = app_state.active_ops.get(user_id, 0)
        if count <= 1:
            app_state.active_ops.pop(user_id, None)
        else:
            app_state.active_ops[user_id] = count - 1


def get_auth_limiter(settings: SettingsDep) -> ratelimit.RateLimiter:
    """Вернуть общий ограничитель частоты запросов аутентификации.

    Параметры окна (rate_limit_max / rate_limit_window) берутся из
    AppSettings и применяются при создании лимитера.
    """
    if app_state.auth_limiter is None:
        app_state.auth_limiter = ratelimit.RateLimiter(
            limit=settings.rate_limit_max,
            window=settings.rate_limit_window,
        )
    return app_state.auth_limiter


def check_auth_rate(limiter: ratelimit.RateLimiter, key: str) -> None:
    """Проверить лимит частоты для ключа и бросить 429 при исчерпании."""
    if not limiter.allow(key):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Слишком много запросов. Повторите позже "
            f"(не более {limiter.limit} за {limiter.window} с)",
        )


def bootstrap(settings: AppSettings) -> None:
    """Инициализировать общее состояние приложения (вызывается при старте)."""
    settings.ensure_dirs()
    settings.ensure_rsa_keys()
    settings.ensure_master_key()  # серверный ключ для шифрования ключей частей
    settings.ensure_tls_certificate()  # HTTPS-сертификат (сервер работает только по TLS)
    app_state.settings = settings
    app_state.db = Database(settings.database_url())
    app_state.db.create_all()
    # Помечаем «зависшие» задачи загрузки (после перезапуска сервера) как
    # failed и удаляем их временные файлы, чтобы не накапливались
    # «брошенные» части без обработки.
    _clear_stuck_uploads(settings)
    # Пул фоновых загрузок создаётся один раз на время жизни приложения.
    app_state.upload_executor = ThreadPoolExecutor(
        max_workers=settings.upload_workers, thread_name_prefix="vfs-upload"
    )
    app_state.auth_limiter = ratelimit.RateLimiter(
        limit=settings.rate_limit_max, window=settings.rate_limit_window
    )
    # Общий прокси-транспорт создаётся сразу при старте (легковесно; сокеты
    # не открываются до первого обращения — lazy). Пустой gateway_url → выключено.
    app_state.proxy_transport = ProxyTransport(
        gateway_url=settings.proxy_gateway_url,
        pool_size=settings.proxy_pool_size,
        max_connections=settings.proxy_max_connections,
        ttl=settings.proxy_connect_ttl,
        bypass=_proxy_bypass(settings.proxy_bypass),
        mode=settings.proxy_mode,
    )
    # Если шлюз задан — включаем глобальный перехват socket.create_connection.
    app_state.proxy_transport.install()
    # Изолированный worker-процесс для операций с частями файлов (если включён).
    # Выполняет store/fetch/purge части в отдельном процессе — внутри безопасно
    # применять прокси, не затрагивая основной процесс (БД/HTTP/SMTP).
    if settings.worker_enabled:
        worker = ChunkWorkerClient(settings, fallback_mode=settings.worker_fallback)
        app_state.chunk_worker = worker
        worker.start()
    # Изолированный key-ring-процесс (хранитель ключей) — если включён. Держит
    # RSA-приватный ключ и расшифрованные user_key отдельно от основного
    # процесса; наружу отдаёт только расшифрованный пароль аккаунта.
    if settings.keyring_enabled:
        client = KeyRingClient(settings)
        app_state.keyring_client = client
        client.start()


def stop_workers() -> None:
    """Остановить фоновые worker-процессы (вызывается при завершении)."""
    worker = app_state.chunk_worker
    if worker is not None:
        worker.stop()
        app_state.chunk_worker = None
    # Останавливаем key-ring отдельно (после worker, чтобы загрузка успела
    # расшифровать пароли, если они ещё нужны при завершении).
    keyring = app_state.keyring_client
    if keyring is not None:
        keyring.stop()
        app_state.keyring_client = None


def _clear_stuck_uploads(settings: AppSettings) -> None:
    """Перевести зависшие задачи загрузки в failed и удалить их temp-файлы."""
    if app_state.db is None:
        return
    stuck_ids = app_state.db.fail_stuck_upload_tasks()
    for task_id in stuck_ids:
        tmp = Path(settings.data_dir) / "uploads" / f"upload-{task_id}.tmp"
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            log.warning("Не удалось удалить temp-файл загрузки %s", tmp)
    if stuck_ids:
        log.info("Загрузки прерваны из-за перезапуска, обработано: %s", stuck_ids)
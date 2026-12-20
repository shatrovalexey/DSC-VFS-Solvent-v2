"""Dependency Injection: доступ к общим компонентам приложения."""

from __future__ import annotations

import asyncio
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


class KeyRingService:
    """Фасад к хранилищу ключей пользователей.

    Единый интерфейс независимо от режима:
      * keyring_enabled=True → делегирует в изолированный key-ring-процесс (IPC);
      * keyring_enabled=False → локальный `UserKeyStore` + crypto (фолбэк/тесты).

    Безопасность: НИ ОДИН метод этого фасада не возвращает открытый user_key
    в основной процесс (кроме единственной санкционированной операции
    `raw_for_client_cert`, которая отдаёт ключ для немедленного встраивания
    в PKCS#12, уходящий клиенту). Наружу идут только результаты: пароль
    аккаунта, готовый cipher пароля/ключа.
    """

    def __init__(
        self,
        settings: AppSettings,
        client: KeyRingClient | None,
        store: UserKeyStore,
    ) -> None:
        self._settings = settings
        self._client = client
        self._store = store
        # «Висящие» сгенерированные ключи для регистрации (локальный режим).
        self._local_pending: dict[str, str] = {}

    @property
    def enabled(self) -> bool:
        return self._client is not None and self._client.enabled

    @property
    def public_key_pem(self) -> str:
        return self._store.public_key_pem

    # -- регистрация (до создания user_id) ----------------------------------

    def prepare_register(self, wrapped_b64: str | None, password: str) -> tuple[str, str]:
        """Подготовить ключ для регистрации: вернуть (pending_token, key_cipher).

        Если передан зашифрованный клиентский ключ (X-VFS-Key) — он
        RSA-расшифровывается и используется; иначе генерируется новый. Ключ
        сохраняется в хранилище под токеном, безопасный key_cipher возвращается
        для записи в БД. Привязка к user_id — через `bind_user`.
        """
        if self.enabled and self._client is not None:
            if wrapped_b64:
                return self._client.register_prepare(wrapped_b64, password)
            return self._client.generate_key(password)
        if wrapped_b64:
            user_key = self._store.decrypt(wrapped_b64)
        else:
            user_key = crypto.generate_user_key()
        import secrets as _secrets

        token = _secrets.token_urlsafe(24)
        self._local_pending[token] = user_key
        key_cipher = crypto.wrap_user_key(user_key, password)
        return token, key_cipher

    def bind_user(self, pending_token: str, user_id: int) -> None:
        """Перенести подготовленный при регистрации ключ на user_id."""
        if self.enabled and self._client is not None:
            self._client.bind_user(pending_token, user_id)
            return
        user_key = self._local_pending.pop(pending_token, None)
        if not user_key:
            raise UserKeyError("неизвестный токен генерации ключа")
        self._store.set(user_id, user_key)

    # -- приём ключа от клиента (X-VFS-Key) ---------------------------------

    def submit_wrapped(self, user_id: int, wrapped_b64: str) -> None:
        """Передать зашифрованный (RSA) user_key в хранилище."""
        if self.enabled and self._client is not None:
            self._client.receive_key(user_id, wrapped_b64)
            return
        self._store.receive(user_id, wrapped_b64)

    def unwrap_store(self, user_id: int, key_cipher: str, password: str) -> None:
        """Восстановить ключ из key_cipher паролем и сохранить (WebDAV Basic)."""
        if self.enabled and self._client is not None:
            self._client.unwrap_store(user_id, key_cipher, password)
            return
        user_key = crypto.unwrap_user_key(key_cipher, password)
        self._store.set(user_id, user_key)

    def set_from_master(self, user_id: int, key_cipher: str, master_key: str) -> None:
        """Восстановить ключ серверным master-key и сохранить (WebDAV mTLS)."""
        if self.enabled and self._client is not None:
            self._client.set_from_master(user_id, key_cipher, master_key)
            return
        user_key = crypto.decrypt_node_password(key_cipher, master_key)
        self._store.set(user_id, user_key)

    def has_key(self, user_id: int) -> bool:
        if self.enabled and self._client is not None:
            return self._client.has_key(user_id)
        return self._store.get(user_id) is not None

    # -- крипто-операции (результат — пароль/cipher, без открытого ключа) ---

    def decrypt_account_password(self, user_id: int, account_id: int) -> str:
        if self.enabled and self._client is not None:
            return self._client.decrypt_account_password(user_id, account_id)
        user_key = self._store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        account = app_state.db.account(account_id, user_id) if app_state.db else None
        if account is None:
            raise UserKeyError(f"аккаунт не найден: {account_id}")
        if not account.password_cipher:
            return ""
        return crypto.decrypt_account_password(account.password_cipher, user_key)

    def encrypt_account_password(self, user_id: int, plain: str) -> str:
        if self.enabled and self._client is not None:
            return self._client.encrypt_account_password(user_id, plain)
        user_key = self._store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        return crypto.encrypt_account_password(plain, user_key)

    def decrypt_cipher(self, user_id: int, cipher_b64: str) -> str:
        if self.enabled and self._client is not None:
            return self._client.decrypt_cipher(user_id, cipher_b64)
        user_key = self._store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        return crypto.decrypt_account_password(cipher_b64, user_key)

    # -- оборачивание/генерация (KEK) --------------------------------------

    def wrap_key(self, user_id: int, password: str) -> str:
        if self.enabled and self._client is not None:
            return self._client.wrap_key(user_id, password)
        return crypto.wrap_user_key(self._store.get(user_id), password)

    def rewrap_from_old(
        self, user_id: int, old_key_cipher: str, old_password: str, new_password: str
    ) -> str:
        """Смена пароля: развернуть ключ старым паролем, обернуть новым."""
        if self.enabled and self._client is not None:
            return self._client.rewrap_from_old(
                user_id, old_key_cipher, old_password, new_password
            )
        user_key = crypto.unwrap_user_key(old_key_cipher, old_password)
        self._store.set(user_id, user_key)
        return crypto.wrap_user_key(user_key, new_password)

    def reset_key(self, user_id: int, new_password: str) -> str:
        """Сброс пароля: новый ключ + перешифровка паролей + вернуть key_cipher.

        В режиме key-ring перешифровка паролей аккаунтов выполняется внутри
        процесса (по старому ключу, если он ещё в кэше). В локальном фолбэке
        (key-ring выключен) перешифровка не выполняется — пароли аккаунтов
        клиент введёт заново.
        """
        if self.enabled and self._client is not None:
            return self._client.reset_key(user_id, new_password)
        new_user_key = crypto.generate_user_key()
        self._store.set(user_id, new_user_key)
        return crypto.wrap_user_key(new_user_key, new_password)

    def drop(self, user_id: int) -> None:
        """Забыть ключ пользователя (выход, бан, удаление аккаунта)."""
        if self.enabled and self._client is not None:
            self._client.drop(user_id)
            return
        self._store.drop(user_id)

    def raw_for_client_cert(self, user_id: int) -> str:
        """ЕДИНСТВЕННОЕ исключение: отдать открытый ключ для встраивания в PKCS#12.

        Клиентский сертификат (mTLS) обязан содержать user_key владельца,
        поэтому ключ возвращается один раз для немедленного упаковывания
        в .p12-файл, уходящий клиенту. Нигде больше не используется.
        """
        if self.enabled and self._client is not None:
            return self._client.export_raw(user_id)
        user_key = self._store.get(user_id)
        if not user_key:
            raise UserKeyError("нет актуального ключа пользователя")
        return user_key


def _get_keyring_service() -> KeyRingService:
    """Вернуть общий фасад key-ring (создаёт локальный стора-фолбэк при первом обращении)."""
    if app_state.keyring_store is None:
        settings = app_state.settings or AppSettings()
        app_state.keyring_store = get_user_key_store(settings)
    return KeyRingService(
        settings=app_state.settings or AppSettings(),
        client=app_state.keyring_client,
        store=app_state.keyring_store,
    )


KeyRingServiceDep = Annotated[KeyRingService, Depends(_get_keyring_service)]


def _retry_params(settings: AppSettings) -> tuple[int, float]:
    sr = settings.storage_retries or {}
    return max(0, int(sr.get("attempts", 3))), max(0.0, float(sr.get("delay", 1.0)))


def _make_driver_factory(
    settings: AppSettings, user_id: int
) -> Callable[[Account], StorageDriver]:
    """Фабрика драйверов хранилища для конкретного пользователя.

    Создаёт драйвер нужного типа для аккаунта, расшифровывая его пароль
    через key-ring (user_key в основной процесс не попадает). Менеджер и
    кэш драйверов не знают о ключах — изоляция слоя БД от хранилищ.
    """
    op_retries, retry_delay = _retry_params(settings)
    proxy_url = settings.proxy_nginx_url
    service = _get_keyring_service()

    def factory(account: Account) -> StorageDriver:
        password = ""
        if account.password_cipher:
            try:
                password = service.decrypt_cipher(user_id, account.password_cipher)
            except UserKeyError:
                raise StorageError(
                    "Отсутствует ключ пользователя для расшифровки пароля аккаунта"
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
    current_user: CurrentUser,
    settings: SettingsDep,
    db: Annotated[Database, Depends(get_db)],
    service: KeyRingServiceDep,
) -> StorageManager:
    return build_storage_manager(settings, db, current_user.id, service)


def build_storage_manager(
    settings: AppSettings, db: Database, user_id: int, service: KeyRingServiceDep = None
) -> StorageManager:
    """Построить StorageManager для пользователя без HTTP-контекста.

    Используется и в DI (`get_storage_manager`), и в фоновых задачах.
    Фабрика драйверов расшифровывает пароли аккаунтов через key-ring по
    `user_id` (открытый ключ в основной процесс не попадает). Менеджер и
    кэш драйверов разделены по пользователю (по user_id), а не по хэшу ключа.
    """
    if service is None:
        service = _get_keyring_service()
    cache = app_state.driver_caches.get(user_id)
    op_retries, retry_delay = _retry_params(settings)
    factory = _make_driver_factory(settings, user_id)
    if cache is None:
        # Фабрика драйверов: расшифровывает пароль аккаунта через key-ring
        # и возвращает экземпляр нужного драйвера. Менеджер и кэш не знают
        # о ключах — изоляция слоя БД от хранилищ.
        cache = DriverCache(factory)
        app_state.driver_caches[user_id] = cache
    return StorageManager(
        db=db,
        chunk_size=settings.chunk_size,
        driver_factory=factory,
        driver_cache=cache,
        master_key=settings.master_key,
        storage_timeouts=settings.storage_timeouts,
        op_retries=op_retries,
        retry_delay=retry_delay,
        chunk_worker=app_state.chunk_worker,
        account_password=(
            lambda account_id, uid: service.decrypt_account_password(uid, account_id)
        ) if service is not None else None,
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
    service: KeyRingServiceDep,
    x_vfs_key: Annotated[str | None, Header()] = None,
) -> KeyRingService:
    """Вернуть службу ключей, гарантируя наличие ключа пользователя.

    Заголовок `X-VFS-Key` содержит user_key, зашифрованный открытым
    ключом сервера (RSA-OAEP), — он уходит напрямую в key-ring, открытый ключ
    в основной процесс не попадает. Если актуального ключа нет и заголовок
    не передан — ошибка 400.
    """
    if not service.has_key(current_user.id):
        if not x_vfs_key:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Требуется заголовок X-VFS-Key (ключ пользователя)",
            )
        try:
            service.submit_wrapped(current_user.id, x_vfs_key)
        except UserKeyError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
    if not service.has_key(current_user.id):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Не удалось получить ключ пользователя",
        )
    return service


CurrentUserKey = Annotated[KeyRingService, Depends(get_current_user_key)]


def _optional_user_key(
    current_user: CurrentUser,
    service: KeyRingServiceDep,
    x_vfs_key: Annotated[str | None, Header()] = None,
) -> KeyRingService | None:
    """Вернуть службу ключей, если ключ пользователя доступен (или передан в заголовке).

    Аналог `CurrentUserKey`, но не требующий ключа: используется в операциях,
    где отсутствие ключа допустимо (закачка файла — если ключа нет, пароли
    аккаунтов расшифровать нельзя, и загрузка упадёт позже на драйвере).
    """
    if service.has_key(current_user.id):
        return service
    if x_vfs_key:
        try:
            service.submit_wrapped(current_user.id, x_vfs_key)
        except UserKeyError:
            return None
        if service.has_key(current_user.id):
            return service
    return None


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
        # Кэш драйверов хранилищ, раздельный по пользователю (по user_id).
        self.driver_caches: dict[int, DriverCache] = {}
        # Прокси-транспорт («Ворота») — ОБЩИЙ для всех пользователей.
        self.proxy_transport: ProxyTransport | None = None
        # Изолированный worker-процесс для операций с частями файлов.
        self.chunk_worker: ChunkWorkerClient | None = None
        # Изолированный key-ring-процесс: хранитель user_key и расшифровки паролей.
        self.keyring_client: KeyRingClient | None = None
        # Локальный фолбэк хранилища ключей (когда key-ring выключен/в тестах).
        self.keyring_store: UserKeyStore | None = None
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
"""Dependency Injection: доступ к общим компонентам приложения."""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from typing import Annotated

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from dsc_vfs_solvent import auth, crypto, ratelimit
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.keyring import UserKeyError, UserKeyStore
from dsc_vfs_solvent.models import Account, User
from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.storage import (
    FTPDriver,
    FTPSDriver,
    IMAPDriver,
    SFTPDriver,
    StorageDriver,
)
from dsc_vfs_solvent.storage.base import StorageError
from dsc_vfs_solvent.storage.manager import DriverCache, StorageManager

_bearer = HTTPBearer(auto_error=False)

# Ограничение частоты запросов на эндпоинты аутентификации:
# не более AUTH_RATE_LIMIT запросов с одного ключа (IP) за AUTH_RATE_WINDOW
# секунд — защита от brute-force и перебора кодов.
AUTH_RATE_LIMIT = 20
AUTH_RATE_WINDOW = 60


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


def _make_driver_factory(
    settings: AppSettings, user_key: str | None
) -> Callable[[Account], StorageDriver]:
    """Фабрика драйверов хранилища для конкретного пользователя.

    Создаёт драйвер нужного типа для аккаунта, расшифровывая его пароль
    ключом пользователя (user_key). Менеджер и кэш драйверов не знают о
    user_key — изоляция слоя БД от хранилищ.
    """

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
        if account.driver == "ftp":
            driver_cls: type[StorageDriver] = FTPDriver
        elif account.driver == "ftps":
            driver_cls = FTPSDriver
        elif account.driver == "sftp":
            driver_cls = SFTPDriver
        else:
            driver_cls = IMAPDriver
        return driver_cls(
            account=account, password=password, chunk_size=settings.chunk_size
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
    )


def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    db: Annotated[Database, Depends(get_db)],
) -> User:
    """Извлечь текущего пользователя из Bearer-токена."""
    token = credentials.credentials if credentials else None
    try:
        return auth.get_current_user(db, token)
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
        # Ограниченный пул потоков для фоновых задач загрузки файлов.
        # Ограничивает число параллельных воркеров (см. upload_workers),
        # чтобы не исчерпать пул соединений к БД и хранилищам.
        self.upload_executor: ThreadPoolExecutor | None = None
        # Ограничитель частоты запросов к эндпоинтам аутентификации.
        self.auth_limiter: ratelimit.RateLimiter | None = None


app_state = _AppState()


def get_auth_limiter() -> ratelimit.RateLimiter:
    """Вернуть общий ограничитель частоты запросов аутентификации."""
    if app_state.auth_limiter is None:
        app_state.auth_limiter = ratelimit.RateLimiter(
            limit=AUTH_RATE_LIMIT, window=AUTH_RATE_WINDOW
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
    app_state.settings = settings
    app_state.db = Database(settings.database_url())
    app_state.db.create_all()
    # Пул фоновых загрузок создаётся один раз на время жизни приложения.
    app_state.upload_executor = ThreadPoolExecutor(
        max_workers=settings.upload_workers, thread_name_prefix="vfs-upload"
    )
    app_state.auth_limiter = ratelimit.RateLimiter(
        limit=AUTH_RATE_LIMIT, window=AUTH_RATE_WINDOW
    )
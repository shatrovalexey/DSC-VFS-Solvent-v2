"""HTTP-эндпоинты REST API.

Многопользовательность: все операции с файлами и аккаунтами выполняются
только от имени аутентифицированного пользователя (CurrentUser).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, File, Header, HTTPException, Query, Request, UploadFile
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select

from dsc_vfs_solvent import auth, crypto, ratelimit
from dsc_vfs_solvent.api.deps import (
    AdminUser,
    CurrentUser,
    CurrentUserKey,
    KeyRingService,
    KeyRingServiceDep,
    SettingsDep,
    _optional_user_key,
    app_state,
    build_storage_manager,
    check_auth_rate,
    get_auth_limiter,
    get_db,
    get_storage_manager,
    get_upload_event_broker,
    get_user_key_store,
    release_op_slot,
    try_acquire_op_slot,
)
from dsc_vfs_solvent.api.schemas import (
    ADMIN_EDITABLE_FIELDS,
    AccountCreate,
    AccountOut,
    AccountUpdate,
    AuthResponse,
    BulkFilesRequest,
    BulkReplicateRequest,
    BulkResult,
    ChangePasswordRequest,
    DeleteAccountRequest,
    FileMove,
    FileNodeOut,
    FileOut,
    FolderCreate,
    FolderMove,
    FolderOut,
    FolderRename,
    Login2faRequest,
    LoginRequest,
    LoginStep1Response,
    MessageResponse,
    PathResolveOut,
    PublicKeyResponse,
    RegisterRequest,
    ResetPasswordRequest,
    SectionOut,
    SettingsOut,
    SettingsUpdate,
    UploadAccepted,
    UploadTaskOut,
    UserOut,
    VerifyEmailRequest,
)
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.keyring import UserKeyError, UserKeyStore
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import Account, FileItem, Folder, User
from dsc_vfs_solvent.storage.base import StorageDriver, StorageError
from dsc_vfs_solvent.storage.factory import ALL_DRIVERS, build_driver
from dsc_vfs_solvent.storage.manager import StorageManager

router = APIRouter(prefix="/api", tags=["core"])

_bearer = HTTPBearer(auto_error=False)

log = get_logger(__name__)


def _require_file(db: Database, file_id: str, user_id: int) -> FileItem:
    """Найти файл пользователя или вернуть 404 (единый паттерн).

    DRY: «Файл не найден» повторяется во многих файловых маршрутах.
    """
    item = db.repos.files.get(file_id, user_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Файл не найден")
    return item


def _auth_fail(exc: auth.AuthError, status_code: int = 400) -> HTTPException:
    """Перевести AuthError в HTTPException (единый паттерн обработки)."""
    return HTTPException(status_code=status_code, detail=str(exc))


# -- Аутентификация -------------------------------------------------------

@router.post("/auth/register", response_model=AuthResponse)
def register(
    request: Request,
    payload: RegisterRequest,
    limiter: Annotated[ratelimit.RateLimiter, Depends(get_auth_limiter)],
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
    svc: KeyRingServiceDep,
    x_vfs_key: Annotated[str | None, Header()] = None,
) -> AuthResponse:
    """Регистрация по e-mail. На почту отправляется код подтверждения.

    Пока e-mail не подтверждён (POST /api/auth/verify), вход невозможен.
    """
    check_auth_rate(limiter, f"register:{request.client.host if request.client else '?'}")
    # Дополнительный лимит по e-mail: нельзя заваливать один адрес кодами.
    check_auth_rate(limiter, f"register-mail:{payload.username.strip().lower()}")
    try:
        pending_token, key_cipher = svc.prepare_register(
            x_vfs_key, payload.password
        )
    except UserKeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        user = auth.register(db, settings, payload.username, payload.password, key_cipher=key_cipher)
        svc.bind_user(pending_token, user.id)
        # Токен не выдаём до подтверждения e-mail.
        return AuthResponse(token="", user=UserOut.model_validate(user))
    except auth.AuthError as exc:
        raise _auth_fail(exc) from exc


@router.post("/auth/verify", response_model=AuthResponse)
def verify_email(
    request: Request,
    payload: VerifyEmailRequest,
    limiter: Annotated[ratelimit.RateLimiter, Depends(get_auth_limiter)],
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> AuthResponse:
    """Подтвердить e-mail кодом из письма и получить токен."""
    check_auth_rate(limiter, f"verify:{request.client.host if request.client else '?'}")
    # Дополнительный лимит по e-mail: защита от перебора 6-значного кода.
    mail_key = f"verify-mail:{payload.username.strip().lower()}"
    check_auth_rate(limiter, mail_key)
    try:
        user = auth.verify_email(db, payload.username, payload.code)
        token = auth.generate_token()
        db.repos.tokens.create(user.id, auth.hash_token(token), ttl=settings.token_ttl_seconds)
    except auth.AuthError as exc:
        raise _auth_fail(exc) from exc
    # Успешное подтверждение — сбрасываем лимит попыток для этого e-mail.
    limiter.reset(mail_key)
    return AuthResponse(token=token, user=UserOut.model_validate(user))


@router.post("/auth/change-password", response_model=MessageResponse)
def change_password(
    payload: ChangePasswordRequest,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
    svc: KeyRingServiceDep,
) -> MessageResponse:
    """Сменить пароль текущего пользователя."""
    try:
        auth.change_password(db, current_user.id, payload.old_password, payload.new_password, svc)
    except auth.AuthError as exc:
        raise _auth_fail(exc) from exc
    return MessageResponse(message="Пароль изменён")


@router.post("/auth/forgot-password", response_model=MessageResponse)
def forgot_password(
    request: Request,
    payload: ResetPasswordRequest,
    limiter: Annotated[ratelimit.RateLimiter, Depends(get_auth_limiter)],
    db: Annotated[Database, Depends(get_db)],
    svc: KeyRingServiceDep,
    settings: SettingsDep,
) -> MessageResponse:
    """Восстановление пароля: сервер генерирует случайный пароль и шлёт на e-mail.

    Перешифровка паролей аккаунтов выполняется внутри key-ring при наличии
    у пользователя актуального ключа.
    """
    check_auth_rate(limiter, f"forgot:{request.client.host if request.client else '?'}")
    # Дополнительный лимит по e-mail: один адрес нельзя заваливать сбросами.
    check_auth_rate(
        limiter,
        f"forgot-mail:{payload.username.strip().lower()}",
    )
    auth.reset_password(db, settings, payload.username, svc)
    return MessageResponse(message="Если e-mail зарегистрирован, новый пароль отправлен")


@router.post("/auth/delete-account", response_model=MessageResponse)
def delete_my_account(
    payload: DeleteAccountRequest,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
    manager: Annotated[StorageManager, Depends(get_storage_manager)],
    svc: KeyRingServiceDep,
) -> MessageResponse:
    """Снять регистрацию: уничтожить файлы и удалить аккаунт.

    Перед удалением записи пользователя пытаемся уничтожить все его файлы во
    внешних хранилищах (manager.purge). Если какую-то часть удалить не удалось
    (сбой соединения с хранилищем и т.п.), ошибка НЕ глотается молча: она
    логируется, а список неудалённых файлов возвращается в сообщении. Сам
    аккаунт пользователя при этом удаляется — даже если остались не до конца
    удалённые внешние части (подтверждено паролем).
    """
    try:
        # Подтверждаем паролем.
        user = db.get(User, current_user.id)
        if user is None or not crypto.verify_password(payload.password, user.password_hash):
            raise auth.AuthError("Неверный пароль")
        # Уничтожаем все файлы во внешних хранилищах; собираем ошибки.
        failed: list[int] = []
        for item in db.repos.files.list(current_user.id, limit=10_000):
            try:
                manager.purge(item.id, user_id=current_user.id)
            except Exception:
                # Не бросаем 400 — аккаунт удаляем всё равно, но не молчим:
                # логируем с полным исключением и запоминаем файл.
                log.exception(
                    "Не удалось уничтожить файл id=%s user_id=%s",
                    item.id, current_user.id,
                )
                failed.append(item.id)
        auth.delete_account(db, current_user.id)
        svc.drop(current_user.id)
    except auth.AuthError as exc:
        raise _auth_fail(exc) from exc

    if failed:
        message = (
            "Аккаунт удалён. Внимание: не удалось уничтожить части файлов "
            f"id={failed}; они могут остаться во внешних хранилищах"
        )
    else:
        message = "Аккаунт удалён, файлы уничтожены"
    return MessageResponse(message=message)


@router.post("/auth/login", response_model=AuthResponse | LoginStep1Response)
def login(
    request: Request,
    payload: LoginRequest,
    limiter: Annotated[ratelimit.RateLimiter, Depends(get_auth_limiter)],
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> AuthResponse | LoginStep1Response:
    """Вход.

    В dev (APP_ENV=dev) — выдаёт токен сразу (2FA отключена). В prod —
    проверяет пароль и отправляет код 2FA на e-mail, возвращая challenge_id
    (токен не выдаётся; второй шаг — /auth/login-2fa).
    """
    check_auth_rate(limiter, f"login:{request.client.host if request.client else '?'}")
    try:
        user, challenge_id, token = auth.login(
            db,
            settings,
            payload.username,
            payload.password,
            token_ttl=settings.token_ttl_seconds,
        )
    except auth.AuthError as exc:
        raise _auth_fail(exc, 401) from exc
    if token is not None:
        return AuthResponse(token=token, user=UserOut.model_validate(user))
    return LoginStep1Response(
        two_factor_required=True,
        challenge_id=challenge_id,
        user=UserOut.model_validate(user),
    )


@router.post("/auth/login-2fa", response_model=AuthResponse)
def login_2fa(
    request: Request,
    payload: Login2faRequest,
    limiter: Annotated[ratelimit.RateLimiter, Depends(get_auth_limiter)],
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> AuthResponse:
    """Второй шаг входа (2FA): сверить код из письма и выдать токен."""
    check_auth_rate(limiter, f"login2fa:{request.client.host if request.client else '?'}")
    try:
        user, token = auth.complete_2fa_login(
            db,
            settings,
            payload.username,
            payload.code,
            payload.challenge_id,
            token_ttl=settings.token_ttl_seconds,
        )
    except auth.AuthError as exc:
        raise _auth_fail(exc, 401) from exc
    return AuthResponse(token=token, user=UserOut.model_validate(user))


@router.post("/auth/logout", response_model=MessageResponse)
def logout(
    current_user: CurrentUser,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
    db: Annotated[Database, Depends(get_db)],
    svc: KeyRingServiceDep,
) -> MessageResponse:
    if credentials:
        db.repos.tokens.revoke(auth.hash_token(credentials.credentials))
    # При выходе забываем ключ пользователя на сервере.
    svc.drop(current_user.id)
    return MessageResponse(message="Выход выполнен")


@router.get("/auth/me", response_model=UserOut)
def me(current_user: CurrentUser) -> User:
    return current_user


@router.get("/auth/public-key", response_model=PublicKeyResponse)
def public_key(
    store: Annotated[UserKeyStore, Depends(get_user_key_store)],
) -> PublicKeyResponse:
    """Открытый RSA-ключ сервера для шифрования ключа пользователя."""
    return PublicKeyResponse(public_key=store.public_key_pem)


@router.post("/auth/key", response_model=MessageResponse)
def submit_key(
    current_user: CurrentUser,
    svc: KeyRingServiceDep,
    x_vfs_key: Annotated[str | None, Header()] = None,
) -> MessageResponse:
    """Передать зашифрованный ключ пользователя на сервер.

    Ключ шифруется открытым ключом сервера (RSA-OAEP), передаётся
    в заголовке X-VFS-Key и передаётся в key-ring в зашифрованном виде.
    """
    if not x_vfs_key:
        raise HTTPException(
            status_code=400,
            detail="Требуется заголовок X-VFS-Key",
        )
    try:
        svc.submit_wrapped(current_user.id, x_vfs_key)
    except UserKeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return MessageResponse(message="Ключ принят")


# -- Администрирование (баны) ---------------------------------------------

@router.get("/admin/users", response_model=list[UserOut])
def admin_list_users(
    _admin: AdminUser,
    db: Annotated[Database, Depends(get_db)],
    q: str | None = Query(default=None, description="Поиск по имени пользователя"),
) -> list[User]:
    """Список пользователей (только администратор), с поиском по имени.

    При просмотре списка автоматически снимаются баны, срок которых наступил
    (первый день месяца, следующего за месяцем установки бана).
    """
    db.repos.users.expire_bans()
    return db.repos.users.list(query=q)


@router.post("/admin/users/{user_id}/ban", response_model=MessageResponse)
def admin_ban_user(
    user_id: int,
    admin: AdminUser,
    db: Annotated[Database, Depends(get_db)],
    svc: KeyRingServiceDep,
) -> MessageResponse:
    """Забанить пользователя (только администратор). Нельзя банить админа."""
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if user.is_admin:
        raise HTTPException(
            status_code=400, detail="Нельзя забанить администратора"
        )
    if user.id == admin.id:
        raise HTTPException(
            status_code=400, detail="Нельзя забанить самого себя"
        )
    db.repos.users.set_banned(user_id, banned=True)
    svc.drop(user_id)
    return MessageResponse(message=f"Пользователь {user.username} забанен")


@router.post("/admin/users/{user_id}/unban", response_model=MessageResponse)
def admin_unban_user(
    user_id: int,
    _admin: AdminUser,
    db: Annotated[Database, Depends(get_db)],
) -> MessageResponse:
    """Разбанить пользователя (только администратор)."""
    user = db.repos.users.set_banned(user_id, banned=False)
    if user is None:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    return MessageResponse(message=f"Пользователь {user.username} разбанен")


# -- Настройки приложения (runtime, через UI) -------------------------------

# Описания редактируемых полей по разделам. Каждый пункт содержит ключ поля
# AppSettings, подпись и краткое описание для подсказки.
_RATE_LIMIT_FIELDS = [
    {
        "key": "rate_limit_max",
        "label": "Макс. событий",
        "hint": "Максимум попыток входа/кодов за окно (защита от перебора)",
    },
    {
        "key": "rate_limit_window",
        "label": "Окно (секунды)",
        "hint": "Длина окна для подсчёта частоты запросов",
    },
]
_TTL_FIELDS = [
    {
        "key": "token_ttl_seconds",
        "label": "Срок токена (секунды)",
        "hint": "Время жизни токена доступа (по умолчанию 30 суток)",
    },
    {
        "key": "code_ttl_seconds",
        "label": "Срок кода (секунды)",
        "hint": "Время действия кода подтверждения e-mail (по умолчанию 30 минут)",
    },
]
_FILES_FIELDS = [
    {
        "key": "chunk_size",
        "label": "Размер чанка (байт)",
        "hint": "Размер части файла (мин. 64 КБ)",
    },
    {
        "key": "upload_workers",
        "label": "Фоновых воркеров",
        "hint": "Число параллельных загрузок файлов",
    },
    {
        "key": "max_active_uploads_per_user",
        "label": "Активных загрузок на пользователя",
        "hint": "Максимум одновременно обрабатываемых загрузок одним пользователем",
    },
    {
        "key": "max_active_ops_per_user",
        "label": "Активных операций на пользователя",
        "hint": "Максимум одновременных тяжёлых операций (репликация/перенос) на пользователя",
    },
    {
        "key": "verify_account_on_save",
        "label": "Проверять подключение аккаунта при сохранении",
        "hint": "Рекомендуется: при добавлении/изменении аккаунта устанавливать соединение с хранилищем",
    },
    {
        "key": "storage_retries_attempts",
        "label": "Повторов операций с хранилищем",
        "hint": "Сколько раз повторять store/fetch/purge при временных сбоях (после первой попытки)",
    },
    {
        "key": "storage_retries_delay",
        "label": "Пауза между повторами (сек)",
        "hint": "Задержка между повторными попытками операции с хранилищем",
    },
]
_SMTP_FIELDS = [
    {
        "key": "smtp_host",
        "label": "SMTP-хост",
        "hint": "Пусто — письма пишутся в лог (режим разработки)",
    },
    {
        "key": "smtp_port",
        "label": "SMTP-порт",
        "hint": "465 — SSL, иначе STARTTLS",
    },
    {
        "key": "smtp_user",
        "label": "SMTP-пользователь",
        "hint": "Логин для аутентификации на сервере",
    },
    {
        "key": "smtp_password",
        "label": "SMTP-пароль",
        "hint": "Оставьте пустым, чтобы не менять при сохранении",
    },
    {
        "key": "smtp_from",
        "label": "Отправитель (From)",
        "hint": "Адрес, от которого отправляются письма",
    },
]

# Сопоставление «ключ поля AppSettings → параметр настройки» для вывода.
def _settings_field_meta() -> list[dict]:
    """Список всех редактируемых полей: ключ + метаданные формы."""
    meta: list[dict] = []
    for section in (
        _RATE_LIMIT_FIELDS,
        _TTL_FIELDS,
        _FILES_FIELDS,
        _SMTP_FIELDS,
    ):
        meta.extend(section)
    return meta


def _section_values_by_key(settings) -> dict:
    """Плоская карта «ключ формы → значение настройки».

    Обычные поля читаются через getattr; вложенные настройки (storage_retries)
    мапятся на отдельные ключи формы.
    """
    sr = settings.storage_retries or {}
    return {
        **{f["key"]: getattr(settings, f["key"]) for f in _settings_field_meta()
           if f["key"] not in ("storage_retries_attempts", "storage_retries_delay")},
        "storage_retries_attempts": sr.get("attempts", 3),
        "storage_retries_delay": sr.get("delay", 1.0),
    }


def _settings_sections(settings) -> list[SectionOut]:
    """Разбить текущие runtime-настройки на смысловые разделы."""
    by_key = {f["key"]: f for f in _settings_field_meta()}
    values = _section_values_by_key(settings)
    sections = []
    for key, title, keys in (
        ("rate_limits", "Ограничение частоты запросов",
         ("rate_limit_max", "rate_limit_window")),
        ("ttl", "Сроки действия",
         ("token_ttl_seconds", "code_ttl_seconds")),
        ("files_workers", "Файлы и воркеры",
         ("chunk_size", "upload_workers", "max_active_uploads_per_user", "max_active_ops_per_user", "verify_account_on_save")),
        ("storage_retries", "Повторы операций с хранилищами",
         ("storage_retries_attempts", "storage_retries_delay")),
        ("smtp", "Почта (SMTP)",
         ("smtp_host", "smtp_port", "smtp_user", "smtp_password", "smtp_from")),
    ):
        fields = []
        for k in keys:
            meta = by_key[k]
            value = values.get(k)
            # Пароль не возвращаем клиенту — только признак «задан» и пустое поле.
            out_value = "" if k == "smtp_password" else value
            fields.append({**meta, "value": out_value})
        sections.append(SectionOut(key=key, title=title, fields=fields))
    return sections


@router.get("/admin/settings", response_model=SettingsOut)
def admin_get_settings(
    _admin: AdminUser,
    settings: SettingsDep,
) -> SettingsOut:
    """Текущие runtime-настройки приложения (только администратор).

    Возвращает только редактируемые поля, сгруппированные по разделам.
    Секреты (RSA-ключи, master_key, пароль БД) не возвращаются.
    """
    return SettingsOut(sections=_settings_sections(settings))


@router.put("/admin/settings", response_model=MessageResponse)
def admin_update_settings(
    _admin: AdminUser,
    payload: SettingsUpdate,
    settings: SettingsDep,
) -> MessageResponse:
    """Принять частичную правку runtime-настроек.

    Валидирует через pydantic (SettingsUpdate), накладывает полученные поля
    на текущий AppSettings и сохраняет в settings.json (AppSettings.save()).
    НЕ применяется на горячую — изменения вступят в силу после перезапуска
    сервера (без hot-reload лимитера/воркеров/кэша).
    """
    values = payload.model_dump_set()
    if not values:
        raise HTTPException(status_code=400, detail="Нет полей для обновления")
    unknown = set(values) - set(ADMIN_EDITABLE_FIELDS)
    if unknown:
        raise HTTPException(
            status_code=400,
            detail=f"Поле не редактируется через UI: {', '.join(sorted(unknown))}",
        )
    # Читаем текущий AppSettings заново, чтобы не потерять существующие
    # настройки файла, и накладываем только переданные поля.
    # Вложенные параметры повторов (storage_retries_*) сворачиваются в dict.
    retry_keys = ("storage_retries_attempts", "storage_retries_delay")
    retry_parts = {k: values.pop(k) for k in retry_keys if k in values}
    apply = dict(values)
    if retry_parts:
        current = dict(settings.storage_retries or {})
        if "storage_retries_attempts" in retry_parts:
            current["attempts"] = retry_parts["storage_retries_attempts"]
        if "storage_retries_delay" in retry_parts:
            current["delay"] = retry_parts["storage_retries_delay"]
        apply["storage_retries"] = current
    updated = settings.model_copy(update=apply)
    updated.save()
    return MessageResponse(message="Настройки сохранены — потребуется перезапуск сервера")


# -- Учётные записи хранилищ ----------------------------------------------

# Все известные драйверы (единый источник — storage.factory).
_ALL_DRIVERS = ALL_DRIVERS
# Обязательные поля по типу драйвера (для создания аккаунта).
_DRIVER_REQUIRED: dict[str, tuple[str, ...]] = {
    d: ("host", "login") for d in ("ftp", "ftps", "sftp", "imap", "webdav", "s3")
}
_DRIVER_REQUIRED["vk"] = ("login",)
_DRIVER_REQUIRED["smb"] = ("host", "login", "path")


def _validate_account_fields(driver: str, data: dict) -> None:
    """Проверить обязательные поля аккаунта по типу драйвера.

    Для обычных драйверов (ftp/ftps/sftp/imap/webdav/s3) обязательны
    host и login; для VK обязателен только «login» (access_token),
    host/port не используются.
    """
    if driver not in _ALL_DRIVERS:
        raise HTTPException(
            status_code=400,
            detail=f"Неизвестный тип хранилища: {driver}",
        )
    for field in _DRIVER_REQUIRED.get(driver, ()):
        if str(data.get(field) or "").strip() == "":
            raise HTTPException(
                status_code=400,
                detail=f"Для типа {driver} не указано поле «{field}»",
            )


@router.get("/accounts", response_model=list[AccountOut])
def list_accounts(
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> list[Account]:
    accounts = db.repos.accounts.list(current_user.id)
    # Число частей по всем аккаунтам одним запросом (GROUP BY) — без N+1.
    nodes_by_account = db.repos.accounts.count_nodes_all(current_user.id)
    for account in accounts:
        account.nodes_count = nodes_by_account.get(account.id, 0)
    return accounts


@router.post("/accounts", response_model=AccountOut)
def create_account(
    payload: AccountCreate,
    current_user: CurrentUser,
    svc: CurrentUserKey,
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> Account:
    driver = payload.driver
    _validate_account_fields(driver, payload.model_dump())

    account = Account(
        user_id=current_user.id,
        driver=driver,
        label=payload.label,
        host=payload.host,
        port=payload.port,
        login=payload.login,
        password_cipher=svc.encrypt_account_password(current_user.id, payload.password),
        path=payload.path,
        enabled=payload.enabled,
    )
    with db.session() as session:
        session.add(account)
        session.flush()
        account_id = account.id

    # Проверка подключения при сохранении (настройка «Рекомендуется»):
    # пробуем установить соединение до того, как аккаунт станет неудаляемо
    # труден в исправлении. При неудаче — удаляем созданную запись и отдаём
    # ошибку клиенту.
    if settings.verify_account_on_save:
        try:
            _prepare_account_driver(
                account=account,
                password=payload.password,
                settings=settings,
            )
        except StorageError as exc:
            with db.session() as session:
                created = session.get(Account, account_id)
                if created is not None and created.user_id == current_user.id:
                    session.delete(created)
            raise HTTPException(
                status_code=400,
                detail=f"Не удалось подключиться к {driver}: {exc}",
            ) from exc

    result = db.repos.accounts.get(account_id, current_user.id)
    if result is None:
        raise HTTPException(status_code=500, detail="Не удалось создать аккаунт")
    result.nodes_count = db.repos.accounts.count_nodes(result.id)
    return result


@router.patch("/accounts/{account_id}", response_model=AccountOut)
def update_account(
    account_id: int,
    payload: AccountUpdate,
    current_user: CurrentUser,
    svc: CurrentUserKey,
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> Account:
    with db.session() as session:
        account = session.get(Account, account_id)
        if account is None or account.user_id != current_user.id:
            raise HTTPException(status_code=404, detail="Аккаунт не найден")
        data = payload.model_dump(exclude_unset=True)
        # Неизвестный тип драйвера недопустим.
        if "driver" in data and data["driver"] not in _ALL_DRIVERS:
            raise HTTPException(
                status_code=400,
                detail=f"Неизвестный тип хранилища: {data['driver']}",
            )
        merged_driver = data.get("driver", account.driver)
        # Валидация: переданные значения не могут «обнулить» обязательные поля.
        _validate_account_fields(merged_driver, data)

        new_password: str | None = None
        if "password" in data:
            new_password = data["password"]
            if new_password is not None:
                account.password_cipher = svc.encrypt_account_password(
                    current_user.id, new_password
                )
        if "password" in data:
            data.pop("password")
        for field, value in data.items():
            setattr(account, field, value)
        session.flush()
        account_id = account.id

    # Проверка подключения после обновления (если включена) — только когда
    # изменились параметры соединения (host/port/login/password/path/driver).
    if (
        settings.verify_account_on_save
        and _account_credentials_changed(payload)
    ):
        account = db.repos.accounts.get(account_id, current_user.id)
        # Effective password: новый, если передан; иначе расшифровываем текущий.
        driver_password = new_password
        if driver_password is None and account is not None:
            driver_password = svc.decrypt_cipher(
                current_user.id, account.password_cipher
            )
        try:
            _prepare_account_driver(
                account=account,
                password=driver_password or "",
                settings=settings,
            )
        except StorageError as exc:
            raise HTTPException(
                status_code=400,
                detail=f"Не удалось подключиться к {account.driver}: {exc}",
            ) from exc

    result = db.repos.accounts.get(account_id, current_user.id)
    if result is None:
        raise HTTPException(status_code=500, detail="Аккаунт не найден")
    result.nodes_count = db.repos.accounts.count_nodes(result.id)
    return result


@router.post("/accounts/{account_id}/check", response_model=AccountOut)
def check_account(
    account_id: int,
    current_user: CurrentUser,
    svc: CurrentUserKey,
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> Account:
    """Проверить/перепроверить доступность аккаунта, обновить метку.

    Авторизованный вызов: клиент передаёт user_key в X-VFS-Key, поэтому
    пароль аккаунта можно расшифровать. Собирается драйвер, вызывается
    `prepare()` (реальное соединение+аутентификация); результат пишется в
    `available`/`last_checked_at`/`last_error` через `db.repos.accounts.set_available`.
    Возвращает аккаунт с обновлённой меткой.
    """
    account = db.repos.accounts.get(account_id, current_user.id)
    if account is None:
        raise HTTPException(status_code=404, detail="Аккаунт не найден")

    try:
        password = svc.decrypt_cipher(current_user.id, account.password_cipher) if account.password_cipher else ""
        _prepare_account_driver(
            account=account,
            password=password,
            settings=settings,
        )
        ok, err = True, None
    except StorageError as exc:
        ok, err = False, str(exc)
    except Exception as exc:
        ok, err = False, str(exc)

    db.repos.accounts.set_available(account_id, current_user.id, ok, err)

    result = db.repos.accounts.get(account_id, current_user.id)
    if result is None:
        raise HTTPException(status_code=500, detail="Аккаунт не найден")
    result.nodes_count = db.repos.accounts.count_nodes(result.id)
    return result


@router.delete("/accounts/{account_id}", response_model=MessageResponse)
def delete_account(
    account_id: int,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
    manager: Annotated[StorageManager, Depends(get_storage_manager)],
    settings: SettingsDep,
) -> MessageResponse:
    with db.session() as session:
        account = session.get(Account, account_id)
        if account is None or account.user_id != current_user.id:
            raise HTTPException(status_code=404, detail="Аккаунт не найден")

    nodes_count = db.repos.accounts.count_nodes(account_id)
    if nodes_count:
        targets = [
            a for a in db.repos.accounts.list_except(current_user.id, account_id) if a.enabled
        ]
        if targets:
            if not try_acquire_op_slot(current_user.id, settings.max_active_ops_per_user):
                raise HTTPException(
                    status_code=429,
                    detail=(
                        f"Слишком много одновременных операций "
                        f"(максимум {settings.max_active_ops_per_user}). "
                        "Дождитесь завершения текущих"
                    ),
                )
            try:
                moved = manager.migrate_account(account_id, user_id=current_user.id)
            except StorageError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            finally:
                release_op_slot(current_user.id)
            message = f"Аккаунт удалён, частей перенесено: {moved}"
        else:
            # Других доступных аккаунтов нет — удаляем последний аккаунт вместе
            # со всеми его частями (файлы пользователя будут безвозвратно
            # уничтожены). Пользователь уже подтвердил это на фронтенде.
            destroyed = manager.destroy_account(account_id, user_id=current_user.id)
            message = f"Аккаунт удалён, файлов уничтожено: {destroyed}"
    else:
        message = "Аккаунт удалён"

    with db.session() as session:
        account = session.get(Account, account_id)
        if account is not None and account.user_id == current_user.id:
            session.delete(account)
    return MessageResponse(message=message)


# Поля аккаунта, которые влияют на соединение с хранилищем. Если хотя бы
# одно из них передано в PATCH — при включённой проверке переподключаемся.
_ACCOUNT_CONNECTION_FIELDS = frozenset(
    {"driver", "host", "port", "login", "password", "path"}
)


def _account_credentials_changed(payload: AccountUpdate) -> bool:
    """Изменились ли параметры соединения аккаунта."""
    data = payload.model_dump(exclude_unset=True)
    return bool(_ACCOUNT_CONNECTION_FIELDS & data.keys())


def _prepare_account_driver(
    account: Account,
    password: str,
    settings,
) -> StorageDriver:
    """Собрать драйвер для аккаунта и установить соединение (prepare).

    Используется для проверки подключения при сохранении учётной записи:
    создаёт драйвер нужного типа с переданным (открытым) паролем и
    вызывает `prepare()`. При неудаче соединения `prepare()` выбрасывает
    `StorageError`. Соединение закрывается до возврата.
    """
    sr = settings.storage_retries or {}
    driver = build_driver(
        account=account,
        password=password,
        chunk_size=settings.chunk_size,
        storage_timeouts=settings.storage_timeouts,
        op_retries=max(0, int(sr.get("attempts", 3))),
        retry_delay=max(0.0, float(sr.get("delay", 1.0))),
    )
    try:
        driver.prepare()
    finally:
        driver.finish()
    return driver


REPLICATION_LEVELS = ("low", "medium", "high")


# -- Файлы ----------------------------------------------------------------


@router.post("/files", response_model=UploadAccepted)
async def upload_file(
    current_user: CurrentUser,
    settings: SettingsDep,
    file: UploadFile = File(...),  # noqa: B008 - FastAPI-дефолт формы
    svc: Annotated[KeyRingService | None, Depends(_optional_user_key)] = None,
    replication: str = Query(default="low", description="Уровень репликации: low/medium/high"),
    folder: str = Query(default="", description="Папка для сохранения файла (пусто — корень)"),
) -> UploadAccepted:
    if not file.filename:
        raise HTTPException(status_code=400, detail="Имя файла не указано")
    if replication not in REPLICATION_LEVELS:
        raise HTTPException(status_code=400, detail="Неверный уровень репликации")
    folder = folder.strip("/\\")

    db = app_state.db
    if db is None:
        raise HTTPException(status_code=500, detail="БД не инициализирована")
    # Rate-limit: максимальное число одновременно активных загрузок
    # на пользователя (настройка max_active_uploads_per_user).
    active = db.repos.tasks.count_active(current_user.id)
    if active >= settings.max_active_uploads_per_user:
        raise HTTPException(
            status_code=429,
            detail=(
                f"Слишком много одновременных загрузок "
                f"(максимум {settings.max_active_uploads_per_user}). "
                "Дождитесь завершения текущих"
            ),
        )
    task = db.repos.tasks.create(user_id=current_user.id, name=file.filename, replication=replication)
    try:
        target_dir = settings.data_dir / "uploads"
        await _save_upload_tmp(file, target_dir, task.id)
    except Exception:
        db.repos.tasks.update(task.id, current_user.id, status="failed", error="Не удалось сохранить временный файл")
        raise HTTPException(status_code=500, detail="Не удалось сохранить файл")

    asyncio.get_running_loop().run_in_executor(
        # Ограниченный пул фоновых загрузок, чтобы не исчерпать соединения
        # к БД/хранилищам большим числом параллельных воркеров.
        app_state.upload_executor,
        _process_upload,
        task.id,
        current_user.id,
        replication,
        folder,
    )
    return UploadAccepted(task_id=task.id, status="pending")

async def _save_upload_tmp(upload: UploadFile, target_dir: Path, task_id: int) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    dest = target_dir / f"upload-{task_id}.tmp"
    with dest.open("wb") as out:
        while True:
            chunk = await upload.read(1024 * 1024)
            if not chunk:
                break
            out.write(chunk)


def _tmp_path(settings: SettingsDep, task_id: int) -> Path:
    return settings.data_dir / "uploads" / f"upload-{task_id}.tmp"


def _process_upload(
    task_id: int, user_id: int, replication: str, folder: str = ""
) -> None:
    from dsc_vfs_solvent.settings import AppSettings

    settings = AppSettings.load()
    db = app_state.db
    if db is None:
        return
    src = _tmp_path(settings, task_id)
    manager = build_storage_manager(settings, db, user_id)
    broker = get_upload_event_broker()

    def _emit(status: str, **extra) -> None:
        """Опубликовать событие статуса задачи всем подписчикам SSE."""
        broker.publish(
            task_id,
            {"task_id": task_id, "status": status, **extra},
        )

    try:
        db.repos.tasks.update(task_id, user_id, status="running")
        _emit("running")

        def _progress(done_chunks: int) -> None:
            db.repos.tasks.update(task_id, user_id, processed_chunks=done_chunks)
            _emit("running", processed_chunks=done_chunks)

        with src.open("rb") as f:
            file_id = manager.store_stream(
                f,
                name=_task_name(db, task_id, user_id),
                user_id=user_id,
                replication=replication,
                folder=folder,
                progress_cb=_progress,
            )
        # Привязываем созданный файл к дереву папок (folder_id), если папка
        # указана: создаём недостающие узлы и синхронизируем строковый путь.
        db.repos.folders.set_file_folder_by_path(user_id, file_id, folder)
        db.repos.tasks.update(task_id, user_id, status="done", file_item_id=file_id)
        _emit("done", file_item_id=file_id)
    except Exception as exc:
        db.repos.tasks.update(task_id, user_id, status="failed", error=str(exc)[:1024])
        _emit("failed", error=str(exc)[:1024])
    finally:
        try:
            src.unlink(missing_ok=True)
        except OSError:
            pass


def _task_name(db, task_id: int, user_id: int) -> str:
    task = db.repos.tasks.get(task_id, user_id)
    return task.name if task else ""


@router.get("/files/tasks/{task_id}", response_model=UploadTaskOut)
def get_upload_task(
    task_id: int,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> UploadTaskOut:
    task = db.repos.tasks.get(task_id, current_user.id)
    if task is None:
        raise HTTPException(status_code=404, detail="Задача не найдена")
    return task


@router.get("/files/tasks/{task_id}/stream")
async def stream_upload_task(
    task_id: int,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> StreamingResponse:
    """Поток реального прогресса фоновой загрузки (Server-Sent Events).

    Отдаёт события `application/x-ndjson`-formatted text/event-stream c
    обновлениями статуса задачи: начальное событие со статусом из БД, далее
    события прогресса в реальном времени от фонового воркера, завершающее
    событие `done`/`failed`. Когда задача завершена, поток закрывается.
    """
    task = db.repos.tasks.get(task_id, current_user.id)
    if task is None:
        raise HTTPException(status_code=404, detail="Задача не найдена")

    broker = get_upload_event_broker()
    queue = broker.subscribe(task_id)

    # Начальное состояние: статус и прогресс из БД (на случай, если события
    # уже прошли до подписки).
    initial = {
        "task_id": task.id,
        "status": task.status,
        "processed_chunks": task.processed_chunks,
        "error": task.error,
        "file_item_id": task.file_item_id,
    }

    async def _render(payload: dict) -> str:
        return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n"

    async def event_source():
        try:
            yield await _render(initial)
            done_status = {"done", "failed"}
            if initial["status"] in done_status:
                return
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30)
                except TimeoutError:
                    # Таймаут — отдаём heartbeat, чтобы соединение не закрыли.
                    yield ": keep-alive\n\n"
                    continue
                yield await _render(event)
                if event.get("status") in done_status:
                    return
        finally:
            broker.unsubscribe(task_id, queue)

    return StreamingResponse(
        event_source(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/files", response_model=list[FileOut])
def list_files(
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
    limit: int = Query(default=100, ge=1, le=1000),
    offset: int = Query(default=0, ge=0),
    folder: str = Query(default="", description="Папка для фильтрации (пусто — корень)"),
) -> list[FileItem]:
    return db.repos.files.list(
        current_user.id, limit=limit, offset=offset,
        folder=folder if folder else None,
    )


@router.get("/files/folders", response_model=list[str])
def list_folders(
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> list[str]:
    """Список папок пользователя (для структуры/фильтра)."""
    return db.repos.files.list_folders(current_user.id)


@router.get("/files/folders/tree", response_model=list[FolderOut])
def list_folder_tree(
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> list[FolderOut]:
    """Дерево папок пользователя (папки с путями)."""
    with db.session() as s:
        folders = s.scalars(
            select(Folder).where(Folder.user_id == current_user.id)
        ).all()
    out = []
    for f in folders:
        path = db.repos.folders.path(f.id, current_user.id)
        out.append(FolderOut(
            id=f.id,
            parent_id=f.parent_id,
            name=f.name,
            path=path,
            created_at=f.created_at,
        ))
    return out


@router.post("/files/folders", response_model=FolderOut, status_code=201)
def create_folder(
    payload: FolderCreate,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> FolderOut:
    """Создать папку (в корне или внутри parent_id)."""
    if payload.parent_id is not None:
        parent = db.repos.folders.get(payload.parent_id, current_user.id)
        if parent is None:
            raise HTTPException(status_code=404, detail="Родительская папка не найдена")
    try:
        folder = db.repos.folders.create(
            current_user.id, payload.name, parent_id=payload.parent_id
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return FolderOut(
        id=folder.id,
        parent_id=folder.parent_id,
        name=folder.name,
        path=db.repos.folders.path(folder.id, current_user.id),
        created_at=folder.created_at,
    )


@router.patch("/files/folders/{folder_id}", response_model=FolderOut)
def rename_folder(
    folder_id: str,
    payload: FolderRename,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> FolderOut:
    """Переименовать папку (обновляет пути вложенных файлов)."""
    try:
        folder = db.repos.folders.rename(folder_id, current_user.id, payload.name)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if folder is None:
        raise HTTPException(status_code=404, detail="Папка не найдена")
    return FolderOut(
        id=folder.id,
        parent_id=folder.parent_id,
        name=folder.name,
        path=db.repos.folders.path(folder.id, current_user.id),
        created_at=folder.created_at,
    )


@router.post("/files/folders/{folder_id}/move", response_model=FolderOut)
def move_folder(
    folder_id: str,
    payload: FolderMove,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> FolderOut:
    """Переместить папку в другого родителя (None — корень)."""
    try:
        folder = db.repos.folders.move(folder_id, current_user.id, payload.parent_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if folder is None:
        raise HTTPException(status_code=404, detail="Папка не найдена")
    return FolderOut(
        id=folder.id,
        parent_id=folder.parent_id,
        name=folder.name,
        path=db.repos.folders.path(folder.id, current_user.id),
        created_at=folder.created_at,
    )


@router.delete("/files/folders/{folder_id}", response_model=MessageResponse)
def delete_folder(
    folder_id: str,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> MessageResponse:
    """Удалить папку с поддеревом; файлы переносятся в корень."""
    if not db.repos.folders.delete(folder_id, current_user.id):
        raise HTTPException(status_code=404, detail="Папка не найдена")
    return MessageResponse(message="Папка удалена")


@router.get("/files/path/resolve", response_model=PathResolveOut)
def resolve_path(
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
    path: str = Query(default="", description="Путь внутри хранилища (без ведущего /)"),
) -> PathResolveOut:
    """Единый резолвер пути → объект (для WebDAV-шлюза).

    Возвращает, на что указывает путь: папку или файл (с их UUID), либо корень.
    Учитывает дерево папок (`folder_id`), с фолбэком на денормализованную
    строку `folder`.
    """
    result = db.repos.folders.resolve_path(current_user.id, path)
    if result is None:
        raise HTTPException(status_code=404, detail="Путь не найден")
    kind, folder_id, file_id = result
    return PathResolveOut(path=path, kind=kind, folder_id=folder_id, file_id=file_id)


@router.post("/files/{file_id}/move", response_model=FileOut)
def move_file(
    file_id: str,
    payload: FileMove,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> FileOut:
    """Переместить файл в другую папку (folder_id: null — корень)."""
    item = db.repos.folders.move_file(file_id, current_user.id, payload.folder_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Файл или папка не найдены")
    return FileOut.model_validate(item)


@router.post("/files/bulk-delete", response_model=BulkResult)
def bulk_delete_files(
    payload: BulkFilesRequest,
    current_user: CurrentUser,
    manager: Annotated[StorageManager, Depends(get_storage_manager)],
) -> BulkResult:
    """Пакетное удаление файлов."""
    result = BulkResult()
    for file_id in payload.file_ids:
        try:
            manager.purge(file_id, user_id=current_user.id)
            result.ok += 1
        except StorageError as exc:
            result.failed += 1
            result.errors[str(file_id)] = str(exc)
    return result


@router.post("/files/bulk-replicate", response_model=BulkResult)
def bulk_replicate_files(
    payload: BulkReplicateRequest,
    current_user: CurrentUser,
    manager: Annotated[StorageManager, Depends(get_storage_manager)],
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> BulkResult:
    """Пакетное изменение уровня репликации группы файлов.

    Для каждого файла уровень приводится к целевому (повышение или понижение,
    см. replicate_file/dereplicate_file). Вся пакетная операция занимает один
    слот активных операций пользователя.
    """
    if payload.level not in REPLICATION_LEVELS:
        raise HTTPException(status_code=400, detail="Неверный уровень репликации")
    if not try_acquire_op_slot(current_user.id, settings.max_active_ops_per_user):
        raise HTTPException(
            status_code=429,
            detail=(
                f"Слишком много одновременных операций "
                f"(максимум {settings.max_active_ops_per_user}). "
                "Дождитесь завершения текущих"
            ),
        )
    result = BulkResult()
    ordering = {"low": 0, "medium": 1, "high": 2}
    try:
        for file_id in payload.file_ids:
            item = db.repos.files.get(file_id, current_user.id)
            if item is None:
                result.failed += 1
                result.errors[str(file_id)] = "Файл не найден"
                continue
            try:
                if ordering[payload.level] > ordering[item.replication]:
                    manager.replicate_file(file_id, current_user.id, payload.level)
                elif ordering[payload.level] < ordering[item.replication]:
                    manager.dereplicate_file(file_id, current_user.id, payload.level)
                result.ok += 1
            except StorageError as exc:
                result.failed += 1
                result.errors[str(file_id)] = str(exc)
    finally:
        release_op_slot(current_user.id)
    return result


@router.get("/files/{file_id}", response_model=FileOut)
def get_file(
    file_id: str,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> FileItem:
    return _require_file(db, file_id, current_user.id)


@router.get("/files/{file_id}/nodes", response_model=list[FileNodeOut])
def get_file_nodes(
    file_id: str,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> list:
    _require_file(db, file_id, current_user.id)
    return db.repos.nodes.for_file(file_id, current_user.id)


@router.get("/files/{file_id}/download")
def download_file(
    file_id: str,
    current_user: CurrentUser,
    manager: Annotated[StorageManager, Depends(get_storage_manager)],
    db: Annotated[Database, Depends(get_db)],
) -> StreamingResponse:
    # Сначала узнаём файл и общее количество частей (одна транзакция).
    item, nodes = db.repos.nodes.with_file(file_id, current_user.id)
    if item is None:
        raise HTTPException(status_code=404, detail="Файл не найден")
    if not nodes:
        raise HTTPException(status_code=400, detail="У файла нет частей")

    filename = Path(item.name).name

    def iterfile():
        # Части скачиваются многопоточно в отдельную временную папку
        # (каждая — в пронумерованный файл), отдаются по порядку
        # и удаляются после отправки.
        yield from manager.fetch_parts_stream(file_id, user_id=current_user.id)

    return StreamingResponse(
        iterfile(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.delete("/files/{file_id}", response_model=MessageResponse)
def delete_file(
    file_id: str,
    current_user: CurrentUser,
    manager: Annotated[StorageManager, Depends(get_storage_manager)],
) -> MessageResponse:
    try:
        manager.purge(file_id, user_id=current_user.id)
    except StorageError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return MessageResponse(message="Файл удалён")


@router.post("/files/{file_id}/replicate", response_model=MessageResponse)
def replicate_file(
    file_id: str,
    current_user: CurrentUser,
    manager: Annotated[StorageManager, Depends(get_storage_manager)],
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
    level: str = Query(default="high", description="Целевой уровень репликации: low/medium/high"),
) -> MessageResponse:
    """Изменить уровень репликации существующего файла (в обе стороны).

    Приводит число копий частей к целевому уровню: если целевой уровень выше
    текущего — добавляются недостающие копии; если ниже — лишние копии
    удаляются (минимум на части всегда остаётся одна копия).
    """
    if level not in REPLICATION_LEVELS:
        raise HTTPException(status_code=400, detail="Неверный уровень репликации")
    # Лимит одновременных «тяжёлых» операций на пользователя.
    if not try_acquire_op_slot(current_user.id, settings.max_active_ops_per_user):
        raise HTTPException(
            status_code=429,
            detail=(
                f"Слишком много одновременных операций "
                f"(максимум {settings.max_active_ops_per_user}). "
                "Дождитесь завершения текущих"
            ),
        )
    try:
        # Определяем направление по текущему уровню файла.
        item = db.repos.files.get(file_id, current_user.id)
        if item is None:
            raise HTTPException(status_code=404, detail="Файл не найден")
        ordering = {"low": 0, "medium": 1, "high": 2}
        try:
            if ordering[level] > ordering[item.replication]:
                changed = manager.replicate_file(file_id, current_user.id, level)
                verb, target = "повышен", "добавлено копий"
            elif ordering[level] < ordering[item.replication]:
                changed = manager.dereplicate_file(file_id, current_user.id, level)
                verb, target = "понижен", "удалено копий"
            else:
                changed = 0
                verb, target = "", "копии не требовались"
        except StorageError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    finally:
        release_op_slot(current_user.id)
    if changed:
        message = f"Уровень репликации {verb} до {level}, {target}: {changed}"
    else:
        message = f"Файл уже на уровне {level} — {target or 'изменения не требуются'}"
    return MessageResponse(message=message)


# -- Healthcheck / readiness -----------------------------------------------

@router.get("/health", include_in_schema=False)
def health() -> dict:
    """Liveness-проверка: сервер жив."""
    return {"status": "ok"}


@router.get("/health/ready", include_in_schema=False)
def readiness(
    settings: SettingsDep,
) -> dict:
    """Readiness-проверка: готов ли сервер принимать трафик.

    Проверяет доступность PostgreSQL. При недоступности БД возвращает 503,
    иначе — 200 со статусом ready.
    """
    db = app_state.db
    ok = db is not None and db.ping()
    body = {"status": "ready" if ok else "not_ready", "db": "ok" if ok else "error"}
    if not ok:
        raise HTTPException(status_code=503, detail=body)
    return body

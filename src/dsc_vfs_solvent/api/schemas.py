"""Pydantic-схемы запросов и ответов REST API."""

from __future__ import annotations

import datetime as dt

from pydantic import BaseModel, ConfigDict, Field


class RegisterRequest(BaseModel):
    username: str = Field(min_length=1, max_length=128, description="E-mail пользователя")
    password: str = Field(min_length=6, max_length=256)


class VerifyEmailRequest(BaseModel):
    username: str = Field(description="E-mail")
    code: str = Field(min_length=6, max_length=6, description="Код из письма")


class ChangePasswordRequest(BaseModel):
    old_password: str
    new_password: str = Field(min_length=6, max_length=256)


class ResetPasswordRequest(BaseModel):
    username: str = Field(description="E-mail")


class DeleteAccountRequest(BaseModel):
    password: str = Field(description="Подтверждение паролем")


class LoginRequest(BaseModel):
    username: str
    password: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    is_admin: bool = False
    banned: bool = False
    # Дата/время установки бана и дата автоматического снятия (начало след. месяца).
    banned_at: dt.datetime | None = None
    banned_until: dt.datetime | None = None
    email_confirmed: bool = True
    must_change_password: bool = False
    created_at: dt.datetime


class AuthResponse(BaseModel):
    token: str
    token_type: str = "bearer"
    user: UserOut


class Login2faRequest(BaseModel):
    username: str = Field(description="E-mail пользователя")
    code: str = Field(min_length=6, max_length=6, description="Код 2FA из письма")
    challenge_id: str = Field(description="Вызов 2FA с первого шага входа")


class LoginStep1Response(BaseModel):
    """Ответ первого шага входа (2FA): требуется ввести код из письма."""

    two_factor_required: bool = True
    challenge_id: str = Field(description="Вызов 2FA для второго шага")
    user: UserOut


class MessageResponse(BaseModel):
    ok: bool = True
    message: str = ""


class PublicKeyResponse(BaseModel):
    """Открытый RSA-ключ сервера (для шифрования ключа пользователя)."""

    public_key: str = ""


class AccountCreate(BaseModel):
    driver: str = Field(description="Тип хранилища: ftp, ftps, sftp, imap, webdav, s3 или vk")
    host: str
    port: int = 0
    login: str
    password: str = ""
    path: str = ""
    enabled: bool = True
    label: str = ""
    timeout_connect: int = Field(
        default=0, ge=0, description="Таймаут соединения, сек (0 — дефолт по типу)"
    )
    timeout_op: int = Field(
        default=0, ge=0, description="Таймаут операции, сек (0 — дефолт по типу)"
    )


class AccountUpdate(BaseModel):
    label: str | None = None
    host: str | None = None
    port: int | None = None
    login: str | None = None
    password: str | None = None
    path: str | None = None
    enabled: bool | None = None
    timeout_connect: int | None = Field(default=None, ge=0)
    timeout_op: int | None = Field(default=None, ge=0)


class AccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    driver: str
    label: str
    host: str
    port: int
    login: str
    path: str
    enabled: bool
    available: bool | None = None
    last_checked_at: dt.datetime | None = None
    last_error: str | None = None
    timeout_connect: int = 0
    timeout_op: int = 0
    created_at: dt.datetime
    nodes_count: int = 0


class FileOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    size: int
    checksum: str
    replication: str = "low"
    folder: str = ""
    folder_id: str | None = None
    created_at: dt.datetime


class FolderOut(BaseModel):
    """Папка в дереве пользователя."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    parent_id: str | None
    name: str
    path: str = ""
    created_at: dt.datetime


class FolderCreate(BaseModel):
    """Создание папки."""

    name: str = Field(min_length=1, max_length=255)
    parent_id: str | None = None


class FolderRename(BaseModel):
    """Переименование папки."""

    name: str = Field(min_length=1, max_length=255)


class FolderMove(BaseModel):
    """Перемещение папки в другого родителя (None — корень)."""

    parent_id: str | None = None


class FileMove(BaseModel):
    """Перемещение файла в другую папку (None — корень)."""

    folder_id: str | None = None


class PathResolveOut(BaseModel):
    """Результат «единого резолвера пути» (WebDAV-подготовка).

    kind: "folder" — путь указывает на папку; "file" — на файл.
    folder_id / file_id — соответствующий UUID, либо None для корня.
    """

    path: str = ""
    kind: str
    folder_id: str | None = None
    file_id: str | None = None


class FileNodeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    file_item_id: str
    account_id: int
    remote_id: str
    position: int


class UploadAccepted(BaseModel):
    """Ответ на приём файла: задача принята, обработка идёт фоном."""

    task_id: int
    status: str = "pending"


class BulkFilesRequest(BaseModel):
    """Тело пакетной операции: список идентификаторов файлов."""

    file_ids: list[str] = Field(default_factory=list, description="Список ID файлов")


class BulkReplicateRequest(BulkFilesRequest):
    """Пакетное изменение уровня репликации группы файлов."""

    level: str = Field(default="medium", description="Целевой уровень репликации")


class BulkResult(BaseModel):
    """Результат пакетной операции."""

    ok: int = 0
    failed: int = 0
    errors: dict[str, str] = Field(default_factory=dict)  # file_id -> ошибка


class UploadTaskOut(BaseModel):
    """Состояние фоновой задачи загрузки."""

    model_config = ConfigDict(from_attributes=True)

    task_id: int
    status: str
    name: str
    replication: str = "low"
    processed_chunks: int = 0
    file_item_id: str | None = None
    error: str = ""
    created_at: dt.datetime


# -- Настройки администрирования ------------------------------------------

# Поля, которые разрешено редактировать через UI. ИНФРАСТРУКТУРНЫЕ поля
# (db_*, rsa_*, master_key, data_dir, api_host/port, config_file, log_level)
# НЕ включены — их меняют только через JSON-файл.
ADMIN_EDITABLE_FIELDS = frozenset({
    "rate_limit_max",
    "rate_limit_window",
    "token_ttl_seconds",
    "code_ttl_seconds",
    "chunk_size",
    "upload_workers",
    "max_active_uploads_per_user",
    "max_active_ops_per_user",
    "verify_account_on_save",
    "storage_retries_attempts",
    "storage_retries_delay",
    "smtp_host",
    "smtp_port",
    "smtp_user",
    "smtp_password",
    "smtp_from",
})


class SettingsUpdate(BaseModel):
    """Частичное обновление runtime-настроек (только редактируемые поля).

    Все поля опциональны: применяются только переданные. Валидация значений
    (диапазоны) наследуется от AppSettings через Field.
    """

    rate_limit_max: int | None = Field(default=None, ge=1, le=10_000)
    rate_limit_window: int | None = Field(default=None, ge=1, le=86_400)
    token_ttl_seconds: int | None = Field(default=None, ge=60, le=365 * 24 * 3600)
    code_ttl_seconds: int | None = Field(default=None, ge=60, le=24 * 3600)
    chunk_size: int | None = Field(default=None, ge=64 * 1024)
    upload_workers: int | None = Field(default=None, ge=1, le=64)
    max_active_uploads_per_user: int | None = Field(default=None, ge=1, le=1000)
    max_active_ops_per_user: int | None = Field(default=None, ge=1, le=1000)
    verify_account_on_save: bool | None = None
    storage_retries_attempts: int | None = Field(default=None, ge=0, le=100)
    storage_retries_delay: float | None = Field(default=None, ge=0, le=3600)
    smtp_host: str | None = Field(default=None, max_length=255)
    smtp_port: int | None = Field(default=None, ge=1, le=65_535)
    smtp_user: str | None = Field(default=None, max_length=255)
    smtp_password: str | None = Field(default=None, max_length=255)
    smtp_from: str | None = Field(default=None, max_length=255)

    def model_dump_set(self) -> dict:
        """Только те поля, что явно переданы (без None)."""
        return {k: v for k, v in self.model_dump().items() if v is not None}


class SectionOut(BaseModel):
    """Один смысловой раздел настроек (для отображения в группе форм)."""

    key: str
    title: str
    fields: list[dict]


class SettingsOut(BaseModel):
    """Текущие runtime-настройки, сгруппированные по смыслу.

    Секреты (rsa_*, master_key, db_password, smtp_password) не возвращаются.
    """

    sections: list[SectionOut]
    requires_restart: bool = False


class ShareOut(BaseModel):
    """Публичная ссылка на скачивание файла (ответ для владельца)."""

    id: int
    file_id: str
    token: str
    name: str = ""
    url: str = ""
    disabled: bool = False
    created_at: dt.datetime


class ShareDownloadOut(BaseModel):
    """Запись журнала скачиваний по публичной ссылке."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    ip: str = ""
    user_agent: str = ""
    referer: str = ""
    downloaded_at: dt.datetime


class ClientCertOut(BaseModel):
    """Клиентский сертификат для mTLS-входа в WebDAV (ответ владельцу)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    fingerprint: str = ""
    label: str = ""
    revoked: bool = False
    issued_at: dt.datetime
    expires_at: dt.datetime


class ClientCertIssueRequest(BaseModel):
    """Запрос на выпуск клиентского сертификата."""

    label: str = Field(default="", max_length=128, description="Подпись/имя сертификата")


class ClientCertIssued(BaseModel):
    """Ответ о выпущенном сертификате (для перехода к скачиванию)."""

    id: int
    fingerprint: str = ""
    message: str = ""
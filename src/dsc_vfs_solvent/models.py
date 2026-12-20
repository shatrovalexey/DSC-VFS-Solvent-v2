"""ORM-модели SQLAlchemy 2.0.

Многопользовательская схема: пользователь владеет аккаунтами хранилищ
и файлами. Данные одного пользователя недоступны другим.
"""

from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, Integer, String, Text, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def default_uid() -> str:
    """Непредсказуемый идентификатор (UUID4) для внешних ключей/путей."""
    return str(uuid.uuid4())


class Base(DeclarativeBase):
    """Базовый класс всех ORM-моделей (объявляет метаданные таблиц)."""



class User(Base):
    """Пользователь системы."""

    __tablename__ = "users"

    # Первичный ключ записи пользователя.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Логин пользователя — адрес электронной почты (уникален, используется для входа).
    username: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    # Проверочная метка пароля (salt$hmac), сам пароль не хранится.
    password_hash: Mapped[str] = mapped_column(String(512), nullable=False)
    # Ключ пользователя, обёрнутый ключом, производным от пароля (KEK).
    # В открытом виде на сервере не хранится.
    key_cipher: Mapped[str] = mapped_column(String(2048), default="", nullable=False)
    # Флаг администратора — даёт доступ к админ-функциям.
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Флаг блокировки: забаненный пользователь не может входить в систему.
    banned: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Дата/время установки бана. None — пользователь не забанен.
    banned_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, default=None
    )
    # E-mail подтверждён кодом из письма (регистрация).
    email_confirmed: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    # Требуется сменить пароль при следующем входе (восстановление пароля).
    must_change_password: Mapped[bool] = mapped_column(
        Boolean, default=False, nullable=False
    )
    # Дата и время создания записи (регистрации пользователя).
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    @property
    def banned_until(self) -> dt.datetime | None:
        """Дата автоматического снятия бана: первый день следующего месяца.

        Бан действует до конца месяца установки и снимается автоматически
        в начале следующего месяца (даже если до конца месяца остался 1 день).
        """
        if self.banned_at is None:
            return None
        banned_at = self.banned_at
        if banned_at.tzinfo is None:
            banned_at = banned_at.replace(tzinfo=dt.UTC)
        if banned_at.month == 12:
            return dt.datetime(banned_at.year + 1, 1, 1, tzinfo=dt.UTC)
        return dt.datetime(banned_at.year, banned_at.month + 1, 1, tzinfo=dt.UTC)

    # Аккаунты хранилищ пользователя (удаляются вместе с пользователем).
    accounts: Mapped[list[Account]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )
    # Файлы пользователя (удаляются вместе с пользователем).
    files: Mapped[list[FileItem]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )
    # Папки пользователя (дерево; удаляются вместе с пользователем).
    folders: Mapped[list[Folder]] = relationship(
        back_populates="owner", cascade="all, delete-orphan"
    )
    # Токены доступа пользователя (удаляются вместе с пользователем).
    tokens: Mapped[list[AuthToken]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    # Фоновые задачи загрузки файлов пользователя.
    upload_tasks: Mapped[list[UploadTask]] = relationship(
        back_populates="owner"
    )
    # Публичные ссылки на скачивание файлов пользователя.
    public_links: Mapped[list[PublicLink]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )
    # Клиентские сертификаты для mTLS-входа в WebDAV.
    client_certificates: Mapped[list[ClientCertificate]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )


class AuthToken(Base):
    """Токен доступа пользователя (хранится только хеш токена)."""

    __tablename__ = "auth_tokens"

    # Первичный ключ записи токена.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Владелец токена; при удалении пользователя токены удаляются каскадно.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # SHA-256 хеш токена (сам токен в БД не хранится).
    token_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    # Дата выдачи токена.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # Дата истечения срока действия токена.
    expires_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    # Обратная ссылка на пользователя-владельца токена.
    user: Mapped[User] = relationship(back_populates="tokens")


class VerificationCode(Base):
    """Код подтверждения e-mail или восстановления пароля.

    Одноразовый код, хранится только его SHA-256 хеш. Используется при
    регистрации (подтверждение e-mail) и при восстановлении пароля.
    """

    __tablename__ = "verification_codes"

    # Первичный ключ записи кода.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # e-mail (для подтверждения при регистрации) или username (для смены пароля).
    identifier: Mapped[str] = mapped_column(
        String(128), nullable=False, index=True
    )
    # SHA-256 хеш одноразового кода (сам код в БД не хранится).
    code_hash: Mapped[str] = mapped_column(String(128), unique=True, nullable=False)
    # Назначение кода: подтверждение e-mail или восстановление пароля.
    purpose: Mapped[str] = mapped_column(
        String(32), default="verify_email", nullable=False
    )
    # Дата создания кода.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # Дата истечения срока действия кода.
    expires_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class LoginChallenge(Base):
    """Одноразовый вызов 2FA при входе в веб-интерфейс.

    Создаётся на первом шаге входа (/auth/login) после проверки пароля,
    при этом на e-mail отправляется код. Второй шаг (/auth/login-2fa)
    сверяет код по challenge_id и выдаёт токен доступа. Запись одноразовая
    и хранит только SHA-256 хеш кода.
    """

    __tablename__ = "login_challenges"

    # Первичный ключ записи.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Случайный id вызова (возвращается клиенту на первом шаге входа).
    challenge_id: Mapped[str] = mapped_column(
        String(128), unique=True, nullable=False, index=True
    )
    # e-mail пользователя, для которого создан вызов.
    username: Mapped[str] = mapped_column(
        String(128), nullable=False, index=True
    )
    # SHA-256 хеш одноразового кода 2FA (сам код в БД не хранится).
    code_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    # Дата создания вызова.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # Дата истечения срока действия вызова (и кода).
    expires_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class Account(Base):
    """Учётная запись внешнего хранилища (FTP/IMAP/WebDAV/S3/VK), принадлежит пользователю."""

    __tablename__ = "accounts"

    # Первичный ключ записи аккаунта.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Владелец аккаунта; при удалении пользователя аккаунты удаляются каскадно.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Тип драйвера хранилища: ftp / ftps / sftp / imap / webdav / s3 / vk.
    driver: Mapped[str] = mapped_column(String(16), nullable=False)
    # Человекочитаемое название аккаунта (отображается в интерфейсе).
    label: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    # Хост (адрес) внешнего хранилища.
    host: Mapped[str] = mapped_column(String(255), nullable=False)
    # Порт подключения (0 — использовать порт по умолчанию для драйвера).
    port: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Логин для подключения к хранилищу.
    login: Mapped[str] = mapped_column(String(255), nullable=False)
    # Пароль шифруется паролем владельца (AES-256-GCM).
    password_cipher: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    # Путь/папка в хранилище, куда сохраняются части файлов.
    path: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    # Флаг доступности: отключённые аккаунты не участвуют в хранении.
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    # Таймаут установления соединения, секунды (0 — взять дефолт по типу
    # драйвера из AppSettings.storage_timeouts).
    timeout_connect: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Таймаут одной операции (store/fetch/purge), секунды (0 — дефолт по типу).
    timeout_op: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Доступность аккаунта (последняя известная проверка): None — ещё не
    # проверялся (или проверка не выполнялась), True — жив, False — найден
    # недоступным/сбойным. Отличается от `enabled` (ручной включатель
    # пользователя): `available` меняется автоматически фоном/при сбое и
    # вручную через «Проверить/перепроверить». Недоступные аккаунты не
    # выбираются при загрузке/выгрузке, независимо от `enabled`.
    available: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Момент последней проверки доступности.
    last_checked_at: Mapped[dt.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    # Текст последней ошибки при проверке/сбое (причина недоступности).
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Дата и время создания записи аккаунта.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Обратная ссылка на пользователя-владельца аккаунта.
    owner: Mapped[User] = relationship(back_populates="accounts")
    # Части файлов, размещённые в этом аккаунте.
    nodes: Mapped[list[FileNode]] = relationship(back_populates="account")


class Folder(Base):
    """Папка пользователя в иерархии хранилища (дерево).

    Реализует «честную» работу с папками: папка — отдельная сущность с
    родителем (`parent_id`) и именем. Вложенность ограничена уровнем
    и максимальной длиной пути. У одного пользователя имя папки уникально
    в пределах родителя (`unique(user_id, parent_id, name)`).

    Путь папки строится рекурсивно от корня и денормализованно дублируется
    в `folder.path` только если понадобится; по умолчанию путь вычисляется
    по дереву parent-ссылок.
    """

    __tablename__ = "folders"

    # Первичный ключ папки — непредсказуемый UUID4 (внешние пути/WebDAV
    # не должны раскрывать счётчик и позволять перебор).
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=default_uid)
    # Владелец папки; при удалении пользователя каскадом.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Родительская папка; NULL — корневая папка пользователя.
    parent_id: Mapped[str | None] = mapped_column(
        ForeignKey("folders.id", ondelete="CASCADE"), nullable=True, index=True
    )
    # Имя папки (без пути и разделителей).
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    # Дата создания папки.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Обратная связь с владельцем.
    owner: Mapped[User] = relationship(back_populates="folders")
    # Родительская папка.
    parent: Mapped[Folder | None] = relationship(
        remote_side=[id], back_populates="children"
    )
    # Дочерние папки (каскадно удаляются вместе с родителем).
    children: Mapped[list[Folder]] = relationship(
        back_populates="parent", cascade="all, delete-orphan"
    )
    # Файлы, лежащие непосредственно в этой папке.
    files: Mapped[list[FileItem]] = relationship(
        back_populates="folder_link"
    )


class FileItem(Base):
    """Файл, сохранённый пользователем в децентрализованное хранилище."""

    __tablename__ = "file_items"

    # Составной индекс (user_id, folder) — под GET /files?folder=, list_folders
    # (DISTINCT folder) и resolve_path. Дублирует Create Index из миграции 0012,
    # чтобы create_all и alembic давали одинаковую схему.
    __table_args__ = (
        Index("ix_file_items_user_id_folder", "user_id", "folder"),
    )

    # Первичный ключ записи файла — непредсказуемый UUID4 (не раскрывает
    # счётчик и не позволяет перебор по идентификатору).
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=default_uid)
    # Владелец файла; при удалении пользователя файлы удаляются каскадно.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Имя файла (как сохранено пользователем).
    name: Mapped[str] = mapped_column(String(4096), nullable=False, index=True)
    # Папка/путь внутри хранилища ("work/reports", пусто — корень).
    # Денормализованный строковый путь (для совместимости API и быстрого
    # фильтра). Канонический источник иерархии — ссылка folder_id.
    folder: Mapped[str] = mapped_column(String(1024), default="", nullable=False, index=True)
    # Папка (дерево), в которой лежит файл; NULL — корень.
    folder_id: Mapped[str | None] = mapped_column(
        ForeignKey("folders.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Размер файла в байтах.
    size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # SHA-256 контрольная сумма содержимого файла (для проверки целостности).
    checksum: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    # Уровень репликации: "high" — копия каждой части на все включённые
    # аккаунты; "medium" — на примерно четверть аккаунтов (минимум 1);
    # "low" — без копий (один экземпляр каждой части).
    replication: Mapped[str] = mapped_column(
        String(16), default="low", nullable=False, index=True
    )
    # Дата и время загрузки/создания файла.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Обратная ссылка на пользователя-владельца файла.
    owner: Mapped[User] = relationship(back_populates="files")
    # Папка, в которой лежит файл (None — корень).
    folder_link: Mapped[Folder | None] = relationship(back_populates="files")
    # Части (nodes), из которых состоит файл; удаляются вместе с файлом.
    nodes: Mapped[list[FileNode]] = relationship(
        back_populates="file_item", cascade="all, delete-orphan"
    )
    # Публичные ссылки на скачивание этого файла; удаляются вместе с файлом.
    public_links: Mapped[list[PublicLink]] = relationship(
        back_populates="file_item", cascade="all, delete-orphan"
    )


class FileNode(Base):
    """Часть файла, размещённая в конкретном аккаунте хранилища."""

    __tablename__ = "file_nodes"

    # Составные индексы под чтение частей (фильтр + порядок без heap-sort):
    #  * (file_item_id, position) — части файла в порядке position (fetch);
    #  * (account_id, file_item_id) — все части аккаунта (перенос/балансировка).
    # Дублируют Create Index из миграции 0012, чтобы create_all свежей БД
    # давал ту же схему, что и alembic-апгрейд.
    __table_args__ = (
        Index("ix_file_nodes_file_item_id_position", "file_item_id", "position"),
        Index("ix_file_nodes_account_id_file_item_id", "account_id", "file_item_id"),
    )

    # Первичный ключ записи части.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Файл, к которому относится часть; при удалении файла части удаляются каскадно.
    file_item_id: Mapped[str] = mapped_column(
        ForeignKey("file_items.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Аккаунт, где физически хранится часть; запрещено удалять аккаунт с частями.
    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    # Идентификатор части во внешнем хранилище (remote id).
    remote_id: Mapped[str] = mapped_column(String(1024), nullable=False)
    # SHA-256 содержимого части (для проверки целостности при переносе
    # и восстановлении реплик).
    checksum: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    # Пароль шифрования части (AES-256-CFB), уникальный для каждой части.
    password: Mapped[str] = mapped_column(String(512), nullable=False)
    # Порядковый номер части в файле (с нуля).
    position: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # Обратная ссылка на файл-владелец части.
    file_item: Mapped[FileItem] = relationship(back_populates="nodes")
    # Обратная ссылка на аккаунт, где хранится часть.
    account: Mapped[Account] = relationship(back_populates="nodes")


class UploadTask(Base):
    """Фоновая задача загрузки файла в децентрализованное хранилище.

    Создаётся при `POST /files` и обрабатывается фоново (вне HTTP-запроса),
    что позволяет не держать соединение открытым на время загрузки всех
    частей. Статусы: pending → running → done | failed.
    """

    __tablename__ = "upload_tasks"

    # Составной индекс (user_id, status) под count_active_upload_tasks и
    # выборку задач пользователя (фильтр по user_id + статус IN). Одиночные
    # индексы на user_id/status покрывают лишь часть. Синхронизирован с
    # миграцией 0012_query_indexes.
    __table_args__ = (
        Index("ix_upload_tasks_user_id_status", "user_id", "status"),
    )

    # Первичный ключ задачи (task_id).
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Владелец загрузки; при удалении пользователя задачи удаляются каскадно.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Имя загружаемого файла.
    name: Mapped[str] = mapped_column(String(4096), nullable=False)
    # Уровень репликации загрузки (low/medium/high).
    replication: Mapped[str] = mapped_column(
        String(16), default="low", nullable=False
    )
    # Статус: pending / running / done / failed.
    status: Mapped[str] = mapped_column(
        String(16), default="pending", nullable=False, index=True
    )
    # Итоговый файл (заполняется при status=done).
    file_item_id: Mapped[str | None] = mapped_column(
        ForeignKey("file_items.id", ondelete="SET NULL"), nullable=True
    )
    # Число уже сохранённых частей (прогресс).
    processed_chunks: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Текст ошибки при status=failed.
    error: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    # Время создания и последнего обновления задачи.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(),
        nullable=False,
    )

    # Владелец загрузки.
    owner: Mapped[User] = relationship(back_populates="upload_tasks")


class UploadLog(Base):
    """Журнал попыток загрузки частей файла в хранилища.

    Фиксирует каждую попытку сохранить часть в конкретный аккаунт: выбранный
    драйвер, время, статус (ok/fail), текст ошибки (таймаут, отказ и т.п.)
    и длительность операции. Используется для последующего анализа таймаутов
    и других проблем с хранилищами (агрегация по account_id/driver/status).
    """

    __tablename__ = "upload_logs"

    # Первичный ключ записи.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Владелец загрузки; при удалении пользователя записи удаляются каскадно.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Файл, часть которого загружалась (FileItem.id); каскад с файлом.
    file_item_id: Mapped[str] = mapped_column(
        ForeignKey("file_items.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Номер части (позиция) в файле.
    position: Mapped[int] = mapped_column(Integer, nullable=False)
    # Аккаунт хранилища, в который выполнялась попытка.
    account_id: Mapped[int] = mapped_column(
        ForeignKey("accounts.id", ondelete="SET NULL"), nullable=True, index=True
    )
    # Тип драйвера хранилища (imap/webdav/ftp/... ) — для фильтра/агрегации.
    driver: Mapped[str] = mapped_column(String(16), default="", nullable=False)
    # Статус попытки: ok / fail.
    status: Mapped[str] = mapped_column(String(8), default="ok", nullable=False)
    # Номер попытки для этой части (1 — первичная, 2+ — фолбэк-перевыбор).
    attempt: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    # Текст ошибки (пусто при ok). Ограничен 1024 — не храним стеки целиком.
    error: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    # Длительность операции сохранения части, миллисекунды.
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Время/дата записи.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class PublicLink(Base):
    """Публичная ссылка на скачивание файла (бессрочная, с ручным отзывом).

    Токен (token) — короткая секретная строка, выступающая «паролем» ссылки:
    любой, кто знает URL `/share/{token}`, может скачать файл без авторизации.
    Считается, что им делятся намеренно. Ссылку можно отозвать (disabled=True),
    тогда она перестаёт действовать; повторно включить её нельзя.

    Чтобы анонимный запрос мог подключиться к хранилищам без ключа владельца,
    пароли задействованных аккаунтов по месту сканируются заново при
    создании ссылки и сохраняются в `account_passwords_cipher` (JSON-словарь
    account_id → пароль), зашифрованном серверным master-ключом.
    """

    __tablename__ = "public_links"

    # Первичный ключ записи ссылки.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Владелец ссылки (владелец файла); при удалении пользователя — каскад.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Файл, на который ведёт ссылка; при удалении файла — каскад.
    file_id: Mapped[str] = mapped_column(
        ForeignKey("file_items.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Секретный токен ссылки (уникален). Хранится в открытом виде — сам по себе
    # является «паролем»; при компрометации БД ссылки отзываются владельцем.
    token: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    # Флаг отзыва ссылки владельцем: True — ссылка не действует.
    disabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Пароли задействованных аккаунтов, зашифрованные серверным master-ключом
    # (JSON: {account_id: cipher}). Пусто, если у файла нет частей/аккаунтов.
    account_passwords_cipher: Mapped[str] = mapped_column(
        String(8192), default="", nullable=False
    )
    # Кто и когда создал ссылку.
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Владелец ссылки.
    user: Mapped[User] = relationship(back_populates="public_links")
    # Файл, на который ведёт ссылка.
    file_item: Mapped[FileItem] = relationship(back_populates="public_links")
    # Журнал скачиваний по этой ссылке (каскадно удаляется со ссылкой).
    downloads: Mapped[list[ShareDownload]] = relationship(
        back_populates="link", cascade="all, delete-orphan"
    )


class ShareDownload(Base):
    """Запись о скачивании файла по публичной ссылке.

    Фиксируется журнал «кто скачал и откуда» (общая информация из заголовков
    запроса и IP): время, IP-адрес, User-Agent и Referer. Идентифицирующая
    информация не хранится — только обезличенные метаданные запроса.
    """

    __tablename__ = "share_downloads"

    # Первичный ключ записи.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # Публичная ссылка, по которой выполнили скачивание; каскад со ссылкой.
    link_id: Mapped[int] = mapped_column(
        ForeignKey("public_links.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # Владелец ссылки/файла (для изоляции: только владелец видит журнал).
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # IP-адрес, с которого поступил запрос (может быть проксировано).
    ip: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    # User-Agent браузера/клиента (может быть большим — Text).
    user_agent: Mapped[str] = mapped_column(Text, default="", nullable=False)
    # Referer (страница, с которой перешли), если задан.
    referer: Mapped[str] = mapped_column(String(2048), default="", nullable=False)
    # Дата/время скачивания.
    downloaded_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )

    # Ссылка, по которой скачали файл.
    link: Mapped[PublicLink] = relationship(back_populates="downloads")


class ClientCertificate(Base):
    """Клиентский сертификат пользователя для mTLS-входа в WebDAV.

    Позволяет авторизоваться в WebDAV без пароля, предъявив сертификат
    (mTLS). Сертификат выдаётся сервером (CA), а его связка с пользователем
    и его `user_key` учитывается в БД.

    Безопасность: открытого `user_key` и закрытого ключа сертификата в БД
    НЕТ. Здесь хранится только отпечаток сертификата (fingerprint) и
    `user_key`, зашифрованный серверным master-ключом.
    """

    __tablename__ = "client_certificates"

    # Первичный ключ записи.
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # SHA-256 отпечаток клиентского сертификата (hex, 64 симв.). Уникален.
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    # Владелец сертификата; при удалении пользователя каскадом.
    user_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # user_key владельца, зашифрованный серверным master-ключом (AES-256-GCM).
    # Нужен при mTLS-входе для расшифровки паролей хранилищ без пароля.
    user_key_cipher: Mapped[str] = mapped_column(String(1024), default="", nullable=False)
    # Отозван ли сертификат (True — больше не пускает в WebDAV).
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # Имя файла, выданное клиенту (label) — например e-mail.
    label: Mapped[str] = mapped_column(String(128), default="", nullable=False)
    # Дата выдачи.
    issued_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # Срок действия (до какого числа сертификат действителен).
    expires_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    # Владелец сертификата.
    user: Mapped[User] = relationship(back_populates="client_certificates")
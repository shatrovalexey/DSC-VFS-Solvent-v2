"""Работа с базой данных через SQLAlchemy 2.0 (PostgreSQL).

`Database` — тонкое ядро БД: движок, сессия с повторным подключением и
общие хелперы. Вся доменная логика вынесена в репозитории (`repos/`),
которые собраны в `Repos` (см. `dsc_vfs_solvent.repos`). Методы `Database`
оставлены как тонкие делегаты на `Repos` для обратной совместимости
потребителей, которые ходят через `db.<метод>`.

Все запросы к данным пользователя фильтруются по user_id — изоляция
между пользователями обеспечивается на уровне доступа к данным.
"""

from __future__ import annotations

import datetime as dt
import time
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, Engine
from sqlalchemy.exc import DBAPIError, DisconnectionError, InterfaceError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import (
    Account,
    AuthToken,
    Base,
    ClientCertificate,
    FileItem,
    FileNode,
    Folder,
    LoginChallenge,
    PublicLink,
    ShareDownload,
    UploadTask,
    User,
    VerificationCode,
)
from dsc_vfs_solvent.repos import Repos

log = get_logger(__name__)

# Сколько раз повторяем операцию при потере соединения с БД
# (первая попытка + повторы).
DB_RETRY_ATTEMPTS = 3
# Пауза между повторами (секунды).
DB_RETRY_DELAY = 0.2


def _is_connection_error(exc: BaseException) -> bool:
    """Является ли исключение ошибкой подключения/потери соединения.

    Покрывает: ошибки соединения/переполнения пула (OperationalError,
    InterfaceError), отзыв соединения пулом (DisconnectionError) и любые
    другие ошибки DBAPI, помеченные SQLAlchemy как «соединение невалидно»
    (connection_invalidated=True). Обычные ошибки запросов (например,
    нарушение уникальности) НЕ считаются ошибками подключения.
    """
    if isinstance(exc, (OperationalError, InterfaceError, DisconnectionError)):
        return True
    if isinstance(exc, DBAPIError):
        orig = exc.orig
        if orig is not None and getattr(orig, "connection_invalidated", False):
            return True
    return False


class Database:
    """Тонкое ядро БД: движок, сессия, повтор соединения и общие хелперы.

    Доменная логика живёт в репозиториях (`self.repos`), см. `Repos`.
    Сохранённые здесь методы просто делегируют в `self.repos`, чтобы
    существующий код (`db.<метод>`) продолжал работать без изменений.
    """

    def __init__(self, url: str | URL) -> None:
        """Создать engine по SQLAlchemy URL (PostgreSQL).

        Пул соединений настраивается под многопоточный доступ
        (до 16 потоков файловых операций).
        """
        self.url = url
        self.engine: Engine = create_engine(
            url,
            pool_size=10,
            max_overflow=20,
            pool_pre_ping=True,
        )
        self.session_factory = sessionmaker(
            bind=self.engine, expire_on_commit=False, autoflush=False
        )
        self.repos = Repos(self)

    @staticmethod
    def _is_connection_error(exc: BaseException) -> bool:
        return _is_connection_error(exc)

    def _dispose_pool(self) -> None:
        """Сбросить пул соединений (dispose) — следующее обращение создаст новое."""
        try:
            self.engine.dispose()
        except Exception:  # noqa: BLE001
            pass

    def _retry_connection_errors(self, func, *args, **kwargs):
        """Выполнить func, повторяя при потере соединения с БД.

        При ошибке подключения пул соединений сбрасывается (dispose), что
        заставляет engine создать новое подключение, и операция выполняется
        заново. Используется для всех операций с БД (DRY): и для сессий,
        и для одношаговых вызовов вроде create_all.
        """
        last_error: BaseException | None = None
        for attempt in range(DB_RETRY_ATTEMPTS):
            try:
                return func(*args, **kwargs)
            except BaseException as exc:
                if not self._is_connection_error(exc):
                    raise
                last_error = exc
                log.warning(
                    "Ошибка подключения к БД (попытка %s/%s): %s",
                    attempt + 1, DB_RETRY_ATTEMPTS, exc,
                )
                self._dispose_pool()
                if attempt + 1 < DB_RETRY_ATTEMPTS:
                    time.sleep(DB_RETRY_DELAY)
        assert last_error is not None
        raise last_error

    @contextmanager
    def session(self) -> Iterator[Session]:
        """Сессия с повторными попытками подключения к СУБД.

        Перед передачей сессии в `with db.session() as s` принудительно
        берётся соединение из пула. Если соединение не удалось установить
        (СУБД недоступна, сервер перезапускается, пул исчерпан), пул
        сбрасывается и попытка повторяется до DB_RETRY_ATTEMPTS раз.
        Благодаря этому все места, использующие `with db.session()`,
        автоматически получают переподключение без дублирования логики (DRY).

        Ошибка подключения, возникшая уже во время выполнения запросов
        внутри блока, пробрасывается вызывающему коду как обычно: повторять
        тело блока невозможно, и при необходимости это делает вызывающий код
        (например, StorageManager уже повторяет операции с частями файлов).
        """
        last_error: BaseException | None = None
        for attempt in range(DB_RETRY_ATTEMPTS):
            session = self.session_factory()
            try:
                # Именно здесь возникает ошибка, если СУБД недоступна:
                # берём соединение из пула до передачи управления блоку.
                session.connection()
            except BaseException as exc:
                session.close()
                if not self._is_connection_error(exc):
                    raise
                last_error = exc
                log.warning(
                    "Ошибка подключения к БД (попытка %s/%s): %s",
                    attempt + 1, DB_RETRY_ATTEMPTS, exc,
                )
                self._dispose_pool()
                if attempt + 1 < DB_RETRY_ATTEMPTS:
                    time.sleep(DB_RETRY_DELAY)
                continue
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise
            finally:
                session.close()
            return
        assert last_error is not None
        raise last_error

    def create_all(self) -> None:
        """Создать все таблицы и индексы одной операцией.

        Используется полное метаданное описание моделей (Base.metadata):
        таблицы и индексы создаются сразу, без последующих ALTER TABLE.
        Для уже существующей базы вызов безопасен (IF NOT EXISTS).
        При потере соединения операция повторяется.
        """
        self._retry_connection_errors(Base.metadata.create_all, self.engine)

    def drop_all(self) -> None:
        """Удалить все таблицы и индексы (полная очистка схемы).

        Используется в тестах для гарантии, что схема соответствует текущим
        моделям (drop + create), а также при сбросе базы. НЕ вызывается в
        обычном жизненном цикле (prod) — там схему эволюционирует Alembic.
        """
        self._retry_connection_errors(Base.metadata.drop_all, self.engine)

    def ping(self) -> bool:
        """Проверить готовность БД лёгким запросом (SELECT 1).

        Возвращает True, если база доступна, иначе False (для healthcheck).
        """
        try:
            with self.engine.connect() as conn:
                conn.execute(text("SELECT 1"))
            return True
        except Exception:  # noqa: BLE001
            return False

    # -- Внутренние хелперы (DRY) -----------------------------------------

    @staticmethod
    def _insert(session: Session, obj) -> int:
        """Добавить объект в сессию, вернуть его первичный ключ."""
        session.add(obj)
        session.flush()
        return obj.id  # type: ignore[no-any-return]

    def _get_owned(self, model: type, item_id: int, user_id: int):
        """Найти объект по id, принадлежащий пользователю."""
        with self.session() as s:
            return s.scalar(
                select(model).where(
                    model.id == item_id,  # type: ignore[attr-defined]
                    model.user_id == user_id,  # type: ignore[attr-defined]
                )
            )

    def get(self, model: type, item_id: int):
        """Получить объект по первичному ключу в управляемой сессии."""
        with self.session() as s:
            return s.get(model, item_id)

    # ======================================================================
    # Доменная логика — делегируется репозиториям (`self.repos`).
    # Методы сохранены для обратной совместимости; новая логика живёт в repos/.
    # ======================================================================

    # -- Пользователи -----------------------------------------------------

    def get_user_by_username(self, username: str) -> User | None:
        """Пользователь по e-mail (username)."""
        return self.repos.users.by_username(username)

    def get_user_by_id(self, user_id: int) -> User | None:
        """Пользователь по первичному ключу."""
        return self.repos.users.by_id(user_id)

    def create_user(
        self,
        username: str,
        password_hash: str,
        key_cipher: str = "",
        is_admin: bool = False,
        email_confirmed: bool = True,
    ) -> User:
        """Создать пользователя."""
        return self.repos.users.create(
            username, password_hash, key_cipher, is_admin, email_confirmed
        )

    def list_users(self, query: str | None = None) -> list[User]:
        """Список всех пользователей (для администратора), с поиском по имени."""
        return self.repos.users.list(query)

    def set_user_banned(self, user_id: int, banned: bool) -> User | None:
        """Забанить/разбанить пользователя."""
        return self.repos.users.set_banned(user_id, banned)

    def expire_bans(self) -> int:
        """Автоматически снять баны, у которых наступил срок (начало месяца)."""
        return self.repos.users.expire_bans()

    def delete_user(self, user_id: int) -> None:
        """Полностью удалить пользователя со всеми данными."""
        self.repos.users.delete(user_id)

    def count_users(self) -> int:
        """Количество пользователей (для назначения первого администратора)."""
        return self.repos.users.count()

    # -- Токены -----------------------------------------------------------

    def create_token(self, user_id: int, token_hash: str, ttl: int) -> AuthToken:
        """Создать токен доступа со сроком действия ttl секунд."""
        return self.repos.tokens.create(user_id, token_hash, ttl)

    def get_user_by_token_hash(self, token_hash: str) -> User | None:
        """Владелец активного токена по его хешу."""
        return self.repos.tokens.user_by_token_hash(token_hash)

    def revoke_token(self, token_hash: str) -> None:
        """Отозвать токен по хешу."""
        self.repos.tokens.revoke(token_hash)

    # -- Коды подтверждения ----------------------------------------------

    def create_verification_code(
        self,
        identifier: str,
        code_hash: str,
        purpose: str = "verify_email",
        ttl: int | None = None,
    ) -> VerificationCode:
        """Сохранить одноразовый код (подтверждение e-mail или сброс пароля)."""
        return self.repos.codes.create(identifier, code_hash, purpose, ttl)

    def verify_code(
        self, identifier: str, code_hash: str, purpose: str
    ) -> bool:
        """Проверить код (хеш) для идентификатора и цели."""
        return self.repos.codes.verify(identifier, code_hash, purpose)

    # -- 2FA вход (login challenges) --------------------------------------

    def create_login_challenge(
        self, challenge_id: str, username: str, code_hash: str, ttl: int
    ) -> LoginChallenge:
        """Сохранить одноразовый вызов 2FA для входа."""
        return self.repos.challenges.create(challenge_id, username, code_hash, ttl)

    def get_login_challenge(
        self, challenge_id: str, username: str
    ) -> LoginChallenge | None:
        """Найти незахваченный (не истёкший) вызов 2FA по id и e-mail."""
        return self.repos.challenges.get(challenge_id, username)

    def consume_login_challenge(self, challenge_id: str) -> bool:
        """Удалить вызов 2FA (одноразовое использование)."""
        return self.repos.challenges.consume(challenge_id)

    # -- Аккаунты ---------------------------------------------------------

    def account(self, account_id: int, user_id: int) -> Account | None:
        """Аккаунт пользователя по id (проверяет владельца)."""
        return self.repos.accounts.get(account_id, user_id)

    def list_accounts(self, user_id: int) -> list[Account]:
        """Все аккаунты пользователя (по id)."""
        return self.repos.accounts.list(user_id)

    def list_accounts_except(self, user_id: int, exclude_account_id: int) -> list[Account]:
        """Аккаунты пользователя, кроме указанного (для переноса частей)."""
        return self.repos.accounts.list_except(user_id, exclude_account_id)

    def set_account_available(
        self,
        account_id: int,
        user_id: int,
        available: bool | None,
        last_error: str | None = None,
    ) -> None:
        """Записать метку доступности аккаунта."""
        self.repos.accounts.set_available(account_id, user_id, available, last_error)

    def count_nodes_for_account(self, account_id: int) -> int:
        """Количество частей файлов, размещённых в аккаунте."""
        return self.repos.accounts.count_nodes(account_id)

    def count_nodes_for_accounts(self, user_id: int) -> dict[int, int]:
        """Число частей по каждому аккаунту пользователя одним запросом."""
        return self.repos.accounts.count_nodes_all(user_id)

    # -- Файлы ------------------------------------------------------------

    def list_files(
        self, user_id: int, limit: int = 100, offset: int = 0,
        folder: str | None = None,
    ) -> list[FileItem]:
        """Список файлов пользователя, опционально фильтрованных по папке."""
        return self.repos.files.list(user_id, limit, offset, folder)

    def list_folders(self, user_id: int) -> list[str]:
        """Все папки пользователя (непустые, без дублей)."""
        return self.repos.files.list_folders(user_id)

    def file_item(self, file_id: str, user_id: int) -> FileItem | None:
        """Файл пользователя по id (проверяет владельца)."""
        return self.repos.files.get(file_id, user_id)

    def rename_file(
        self, file_id: str, user_id: int, new_name: str
    ) -> FileItem | None:
        """Переименовать файл (обновляет только имя)."""
        return self.repos.files.rename(file_id, user_id, new_name)

    # -- Журнал попыток загрузки частей -----------------------------------

    def record_upload_log(
        self,
        user_id: int,
        file_item_id: str,
        position: int,
        account_id: int | None,
        driver: str,
        status: str,
        attempt: int = 1,
        error: str = "",
        duration_ms: int = 0,
    ) -> None:
        """Записать в журнал одну попытку сохранить часть файла в хранилище."""
        self.repos.nodes.record_upload_log(
            user_id, file_item_id, position, account_id, driver,
            status, attempt, error, duration_ms,
        )

    # -- Папки (дерево) ----------------------------------------------------

    def folder(self, folder_id: str, user_id: int) -> Folder | None:
        """Папка пользователя по id (проверяет владельца)."""
        return self.repos.folders.get(folder_id, user_id)

    def folder_path(self, folder_id: str, user_id: int) -> str:
        """Строковый путь папки от корня (например "work/reports")."""
        return self.repos.folders.path(folder_id, user_id)

    def create_folder(
        self, user_id: int, name: str, parent_id: str | None = None
    ) -> Folder:
        """Создать папку у пользователя (в родителе, по умолчанию в корне)."""
        return self.repos.folders.create(user_id, name, parent_id)

    def rename_folder(
        self, folder_id: str, user_id: int, new_name: str
    ) -> Folder | None:
        """Переименовать папку (обновляет пути дочерних папок и файлов)."""
        return self.repos.folders.rename(folder_id, user_id, new_name)

    def move_folder(
        self, folder_id: str, user_id: int, new_parent_id: str | None
    ) -> Folder | None:
        """Переместить папку в другую родительскую (None — корень)."""
        return self.repos.folders.move(folder_id, user_id, new_parent_id)

    def delete_folder(self, folder_id: str, user_id: int) -> bool:
        """Удалить папку и всё её поддерево."""
        return self.repos.folders.delete(folder_id, user_id)

    def folder_subtree_ids(self, folder_id: str, user_id: int) -> set[str]:
        """Множество id папки и всех её потомков (для владельца)."""
        return self.repos.folders.subtree_ids(folder_id, user_id)

    def ensure_folder_by_path(
        self, user_id: int, path: str
    ) -> str | None:
        """Найти или создать папку по строковому пути (mkdir -p)."""
        return self.repos.folders.ensure_by_path(user_id, path)

    def set_file_folder_by_path(
        self, user_id: int, file_id: str, path: str
    ) -> None:
        """Назначить файлу папку по пути (создаёт недостающие, sync-путь)."""
        self.repos.folders.set_file_folder_by_path(user_id, file_id, path)

    def resolve_path(
        self, user_id: int, path: str
    ) -> tuple[str, str | None, str | None] | None:
        """Единый резолвер пути → объект (папка/файл/корень)."""
        return self.repos.folders.resolve_path(user_id, path)

    def move_file(
        self, file_id: str, user_id: int, new_folder_id: str | None
    ) -> FileItem | None:
        """Переместить файл в другую папку (None — корень)."""
        return self.repos.folders.move_file(file_id, user_id, new_folder_id)

    def dav_children(
        self, user_id: int, folder_id: str | None
    ) -> list[tuple[str, str, str | None, str | None, int, dt.datetime]]:
        """Дети папки/корня для WebDAV-PROPFIND."""
        return self.repos.folders.dav_children(user_id, folder_id)

    # -- Части файлов (FileNode) ------------------------------------------

    def get_file_with_nodes(
        self, file_id: str, user_id: int
    ) -> tuple[FileItem | None, list[FileNode]]:
        """Прочитать файл и все его части в одной транзакции."""
        return self.repos.nodes.with_file(file_id, user_id)

    def file_nodes(self, file_item_id: str, user_id: int) -> list[FileNode]:
        """Части файла, принадлежащего пользователю."""
        return self.repos.nodes.for_file(file_item_id, user_id)

    def account_nodes(self, account_id: int, user_id: int) -> list[FileNode]:
        """Все части, размещённые в аккаунте пользователя."""
        return self.repos.nodes.for_account(account_id, user_id)

    def file_items_with_nodes_in_account(
        self, account_id: int, user_id: int
    ) -> list[FileItem]:
        """Файлы пользователя, у которых есть хотя бы одна часть в аккаунте."""
        return self.repos.nodes.file_items_in_account(account_id, user_id)

    # -- Фоновые задачи загрузки -------------------------------------------

    def create_upload_task(
        self, user_id: int, name: str, replication: str
    ) -> UploadTask:
        """Создать фоновую задачу загрузки файла (pending)."""
        return self.repos.tasks.create(user_id, name, replication)

    def fail_stuck_upload_tasks(self) -> list[int]:
        """Пометить «зависшие» задачи загрузки как failed (после перезапуска)."""
        return self.repos.tasks.fail_stuck()

    def update_upload_task(
        self,
        task_id: int,
        user_id: int,
        *,
        status: str | None = None,
        processed_chunks: int | None = None,
        file_item_id: str | None = None,
        error: str | None = None,
    ) -> None:
        """Обновить задачу загрузки пользователя."""
        self.repos.tasks.update(
            task_id, user_id,
            status=status, processed_chunks=processed_chunks,
            file_item_id=file_item_id, error=error,
        )

    def upload_task(self, task_id: int, user_id: int) -> UploadTask | None:
        """Задача загрузки пользователя (по task_id + владельцу)."""
        return self.repos.tasks.get(task_id, user_id)

    def count_active_upload_tasks(self, user_id: int) -> int:
        """Число активных (pending/running) задач загрузки пользователя."""
        return self.repos.tasks.count_active(user_id)

    # -- Публичные ссылки ----------------------------------------------------

    def create_public_link(
        self,
        user_id: int,
        file_id: str,
        token: str,
        account_passwords_cipher: str = "",
    ) -> PublicLink:
        """Создать публичную ссылку на скачивание файла."""
        return self.repos.shares.create(
            user_id, file_id, token, account_passwords_cipher
        )

    def public_link_owned(
        self, link_id: int, user_id: int
    ) -> PublicLink | None:
        """Ссылка по id, принадлежащая пользователю."""
        return self.repos.shares.owned(link_id, user_id)

    def list_public_links(self, user_id: int) -> list[PublicLink]:
        """Все публичные ссылки пользователя (новые первыми)."""
        return self.repos.shares.list_for_user(user_id)

    def public_link_by_token(
        self, token: str
    ) -> PublicLink | None:
        """Активная (не отозванная) публичная ссылка по токену."""
        return self.repos.shares.by_token(token)

    def revoke_public_link(self, link_id: int, user_id: int) -> bool:
        """Отозвать публичную ссылку владельца."""
        return self.repos.shares.revoke(link_id, user_id)

    def record_share_download(
        self,
        link_id: int,
        user_id: int,
        ip: str = "",
        user_agent: str = "",
        referer: str = "",
    ) -> None:
        """Записать в журнал факт скачивания файла по публичной ссылке."""
        self.repos.shares.record_download(link_id, user_id, ip, user_agent, referer)

    def list_share_downloads(
        self, link_id: int, user_id: int, limit: int = 200
    ) -> list[ShareDownload]:
        """Журнал скачиваний по ссылке, видимый только её владельцу."""
        return self.repos.shares.list_downloads(link_id, user_id, limit)

    # -- Клиентские сертификаты (mTLS WebDAV) -------------------------------

    def create_client_certificate(
        self,
        user_id: int,
        fingerprint: str,
        user_key_cipher: str,
        label: str = "",
        expires_at: dt.datetime | None = None,
    ) -> ClientCertificate:
        """Зарегистрировать выданный клиентский сертификат в БД."""
        return self.repos.certs.create(
            user_id, fingerprint, user_key_cipher, label, expires_at
        )

    def client_certificate_by_fingerprint(
        self, fingerprint: str
    ) -> ClientCertificate | None:
        """Активный (не отозванный) клиентский сертификат по отпечатку."""
        return self.repos.certs.by_fingerprint(fingerprint)

    def client_certificate_owned(
        self, cert_id: int, user_id: int
    ) -> ClientCertificate | None:
        """Сертификат по id, принадлежащий пользователю."""
        return self.repos.certs.owned(cert_id, user_id)

    def list_client_certificates(self, user_id: int) -> list[ClientCertificate]:
        """Все клиентские сертификаты пользователя (новые первыми)."""
        return self.repos.certs.list_for_user(user_id)

    def revoke_client_certificate(self, cert_id: int, user_id: int) -> bool:
        """Отозвать клиентский сертификат владельца."""
        return self.repos.certs.revoke(cert_id, user_id)
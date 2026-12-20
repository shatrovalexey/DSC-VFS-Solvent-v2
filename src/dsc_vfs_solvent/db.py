"""Работа с базой данных через SQLAlchemy 2.0 (PostgreSQL).

Все запросы к данным пользователя фильтруются по user_id — изоляция
между пользователями обеспечивается на уровне доступа к данным.
"""

from __future__ import annotations

import datetime as dt
import time
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, delete, func, or_, select, text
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
    UploadLog,
    UploadTask,
    User,
    VerificationCode,
)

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
    """Обёртка над engine/session SQLAlchemy."""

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

    # -- Пользователи -----------------------------------------------------

    def get_user_by_username(self, username: str) -> User | None:
        with self.session() as s:
            return s.scalar(select(User).where(User.username == username))

    def get_user_by_id(self, user_id: int) -> User | None:
        """Пользователь по первичному ключу."""
        return self.get(User, user_id)

    def create_user(
        self,
        username: str,
        password_hash: str,
        key_cipher: str = "",
        is_admin: bool = False,
        email_confirmed: bool = True,
    ) -> User:
        with self.session() as s:
            user_id = self._insert(
                s,
                User(
                    username=username,
                    password_hash=password_hash,
                    key_cipher=key_cipher,
                    is_admin=is_admin,
                    email_confirmed=email_confirmed,
                ),
            )
        result = self.get(User, user_id)
        if result is None:
            raise RuntimeError("Не удалось создать пользователя")
        return result

    def list_users(self, query: str | None = None) -> list[User]:
        """Список всех пользователей (для администратора), с поиском по имени."""
        with self.session() as s:
            stmt = select(User)
            if query:
                stmt = stmt.where(User.username.ilike(f"%{query}%"))
            return list(s.scalars(stmt.order_by(User.id)))

    def set_user_banned(self, user_id: int, banned: bool) -> User | None:
        """Забанить/разбанить пользователя.

        При бане фиксируется дата/время установки (banned_at), все токены
        доступа отзываются. Разбан сбрасывает banned_at в None.
        """
        with self.session() as s:
            user = s.get(User, user_id)
            if user is None:
                return None
            user.banned = banned
            if banned:
                user.banned_at = dt.datetime.now(dt.UTC)
                # При бане отзываем все токены доступа.
                s.execute(delete(AuthToken).where(AuthToken.user_id == user_id))
            else:
                user.banned_at = None
            s.flush()
        return self.get(User, user_id)

    def expire_bans(self) -> int:
        """Автоматически снять баны, у которых наступил срок (начало месяца).

        Бан снимается в первый день месяца, следующего за месяцем установки,
        даже если до конца месяца оставался 1 день. Возвращает количество
        снятых банов.
        """
        now = dt.datetime.now(dt.UTC)
        with self.session() as s:
            users = list(
                s.scalars(
                    select(User).where(
                        User.banned.is_(True),
                        User.banned_at.is_not(None),
                    )
                )
            )
            expired: list[User] = []
            for user in users:
                if user.banned_until is not None and user.banned_until <= now:
                    expired.append(user)
            for user in expired:
                user.banned = False
                user.banned_at = None
            s.flush()
            return len(expired)

    def delete_user(self, user_id: int) -> None:
        """Полностью удалить пользователя со всеми данными.

        Удаляются: аккаунты, файлы (каскадно FileNode), токены, коды
        подтверждения и сам пользователь.
        """
        with self.session() as s:
            user = s.get(User, user_id)
            if user is None:
                return
            # Каскадные связи (accounts, files, tokens) удаляются через
            # relationship cascade; коды подтверждения удаляем явно.
            s.execute(
                delete(VerificationCode).where(
                    VerificationCode.identifier == user.username
                )
            )
            s.delete(user)

    def count_users(self) -> int:
        """Количество пользователей (для назначения первого администратора)."""
        with self.session() as s:
            return int(s.scalar(select(func.count(User.id))) or 0)

    # -- Токены -----------------------------------------------------------

    def create_token(self, user_id: int, token_hash: str, ttl: int) -> AuthToken:
        """Создать токен доступа со сроком действия ttl секунд.

        ttl передаётся из AppSettings.token_ttl_seconds (обязателен) — единый
        источник срока действия токена определён в settings.py
        (DEFAULT_TOKEN_TTL_SECONDS). Значение не зашито здесь, чтобы не
        дублировать константу.
        """
        expires = dt.datetime.now(dt.UTC) + dt.timedelta(seconds=ttl)
        with self.session() as s:
            token_id = self._insert(
                s,
                AuthToken(
                    user_id=user_id,
                    token_hash=token_hash,
                    expires_at=expires,
                ),
            )
        result = self.get(AuthToken, token_id)
        if result is None:
            raise RuntimeError("Не удалось создать токен")
        return result

    def get_user_by_token_hash(self, token_hash: str) -> User | None:
        now = dt.datetime.now(dt.UTC)
        with self.session() as s:
            token = s.scalar(
                select(AuthToken).where(
                    AuthToken.token_hash == token_hash,
                    AuthToken.expires_at > now,
                )
            )
            if token is None:
                return None
            return s.get(User, token.user_id)

    def revoke_token(self, token_hash: str) -> None:
        with self.session() as s:
            s.execute(delete(AuthToken).where(AuthToken.token_hash == token_hash))

    # -- Коды подтверждения ----------------------------------------------

    def create_verification_code(
        self,
        identifier: str,
        code_hash: str,
        purpose: str = "verify_email",
        ttl: int | None = None,
    ) -> VerificationCode:
        """Сохранить одноразовый код (подтверждение e-mail или сброс пароля).

        ttl в секундах берётся из AppSettings (code_ttl_seconds); если не
        задан — используется умолчание 30 минут (для обратной совместимости).
        """
        minutes = dt.timedelta(minutes=30) if ttl is None else dt.timedelta(seconds=ttl)
        with self.session() as s:
            # Гасим старые коды для этого идентификатора и цели.
            s.execute(
                delete(VerificationCode).where(
                    VerificationCode.identifier == identifier,
                    VerificationCode.purpose == purpose,
                )
            )
            code_id = self._insert(
                s,
                VerificationCode(
                    identifier=identifier,
                    code_hash=code_hash,
                    purpose=purpose,
                    expires_at=dt.datetime.now(dt.UTC) + minutes,
                ),
            )
        result = self.get(VerificationCode, code_id)
        if result is None:
            raise RuntimeError("Не удалось сохранить код подтверждения")
        return result

    def verify_code(
        self, identifier: str, code_hash: str, purpose: str
    ) -> bool:
        """Проверить код (хеш) для идентификатора и цели.

        Код одноразовый: при успешной проверке удаляется.
        """
        now = dt.datetime.now(dt.UTC)
        with self.session() as s:
            code = s.scalar(
                select(VerificationCode).where(
                    VerificationCode.identifier == identifier,
                    VerificationCode.purpose == purpose,
                    VerificationCode.expires_at > now,
                )
            )
            if code is None or code.code_hash != code_hash:
                return False
            s.delete(code)
            return True

    # -- 2FA вход (login challenges) --------------------------------------

    def create_login_challenge(
        self, challenge_id: str, username: str, code_hash: str, ttl: int
    ) -> LoginChallenge:
        """Сохранить одноразовый вызов 2FA для входа.

        Создаётся на первом шаге входа (/auth/login) после проверки пароля.
        Старые неиспользованные вызовы этого пользователя удаляются.
        """
        with self.session() as s:
            s.execute(
                delete(LoginChallenge).where(LoginChallenge.username == username)
            )
            challenge_id_db = self._insert(
                s,
                LoginChallenge(
                    challenge_id=challenge_id,
                    username=username,
                    code_hash=code_hash,
                    expires_at=dt.datetime.now(dt.UTC)
                    + dt.timedelta(seconds=ttl),
                ),
            )
        result = self.get(LoginChallenge, challenge_id_db)
        if result is None:
            raise RuntimeError("Не удалось сохранить вызов 2FA")
        return result

    def get_login_challenge(
        self, challenge_id: str, username: str
    ) -> LoginChallenge | None:
        """Найти незахваченный (не истёкший) вызов 2FA по id и e-mail."""
        now = dt.datetime.now(dt.UTC)
        with self.session() as s:
            return s.scalar(
                select(LoginChallenge).where(
                    LoginChallenge.challenge_id == challenge_id,
                    LoginChallenge.username == username,
                    LoginChallenge.expires_at > now,
                )
            )

    def consume_login_challenge(self, challenge_id: str) -> bool:
        """Удалить вызов 2FA (одноразовое использование)."""
        with self.session() as s:
            s.execute(
                delete(LoginChallenge).where(
                    LoginChallenge.challenge_id == challenge_id
                )
            )
        return True

    # -- Общие хелперы ----------------------------------------------------

    def get(self, model: type, item_id: int):
        """Получить объект по первичному ключу в управляемой сессии."""
        with self.session() as s:
            return s.get(model, item_id)

    def account(self, account_id: int, user_id: int) -> Account | None:
        return self._get_owned(Account, account_id, user_id)

    def list_accounts(self, user_id: int) -> list[Account]:
        with self.session() as s:
            return list(
                s.scalars(
                    select(Account)
                    .where(Account.user_id == user_id)
                    .order_by(Account.id)
                )
            )

    def list_files(
        self, user_id: int, limit: int = 100, offset: int = 0,
        folder: str | None = None,
    ) -> list[FileItem]:
        """Список файлов пользователя, опционально фильтрованных по папке."""
        with self.session() as s:
            stmt = (
                select(FileItem)
                .where(FileItem.user_id == user_id)
            )
            if folder is not None:
                stmt = stmt.where(FileItem.folder == folder)
            stmt = (
                stmt.order_by(FileItem.created_at.desc())
                .limit(limit)
                .offset(offset)
            )
            return list(s.scalars(stmt))

    def list_folders(self, user_id: int) -> list[str]:
        """Все папки пользователя (непустые, без дублей)."""
        with self.session() as s:
            rows = s.execute(
                select(FileItem.folder)
                .where(
                    FileItem.user_id == user_id,
                    FileItem.folder != "",
                )
                .distinct()
                .order_by(FileItem.folder)
            ).all()
            return [r[0] for r in rows]

    # -- Папки (дерево) ----------------------------------------------------

    def folder(self, folder_id: str, user_id: int) -> Folder | None:
        """Папка пользователя по id (проверяет владельца)."""
        with self.session() as s:
            return s.scalar(
                select(Folder).where(
                    Folder.id == folder_id,
                    Folder.user_id == user_id,
                )
            )

    def folder_path(self, folder_id: str, user_id: int) -> str:
        """Строковый путь папки от корня (например "work/reports").

        Строится по цепочке parent-ссылок; корень папки даёт "". Для
        несуществующей/чужой папки возвращает пусто.
        """
        with self.session() as s:
            node = s.scalar(
                select(Folder).where(
                    Folder.id == folder_id,
                    Folder.user_id == user_id,
                )
            )
            if node is None:
                return ""
            parts: list[str] = []
            while node is not None:
                parts.append(node.name)
                node = node.parent
            return "/".join(reversed(parts))

    def create_folder(
        self, user_id: int, name: str, parent_id: str | None = None
    ) -> Folder:
        """Создать папку у пользователя (в родителе, по умолчанию в корне).

        Имя нормализуется: убираются разделители, пустые имена отклоняются.
        """
        name = name.strip().replace("/", "").replace("\\", "")
        if not name:
            raise ValueError("Имя папки не может быть пустым")
        with self.session() as s:
            folder = Folder(user_id=user_id, name=name, parent_id=parent_id)
            s.add(folder)
            s.flush()
            s.refresh(folder)
            return folder

    def rename_folder(
        self, folder_id: str, user_id: int, new_name: str
    ) -> Folder | None:
        """Переименовать папку (обновляет пути дочерних папок и файлов)."""
        new_name = new_name.strip().replace("/", "").replace("\\", "")
        if not new_name:
            raise ValueError("Имя папки не может быть пустым")
        with self.session() as s:
            folder = s.scalar(
                select(Folder).where(
                    Folder.id == folder_id,
                    Folder.user_id == user_id,
                )
            )
            if folder is None:
                return None
            folder.name = new_name
            self._recompute_subtree_paths(s, folder, user_id)
            return folder

    def _recompute_subtree_paths(
        self, session, folder: Folder, user_id: int
    ) -> None:
        """Пересчитать денормализованные `FileItem.folder` для папки и потомков.

        Вызывается после переименования/перемещения папки: обновляет строковые
        пути всех файлов под папкой, чтобы `GET /files?folder=` оставался
        согласованным с деревом.
        """
        # Собираем поддерево (папка и все потомки), строим каждый путь.
        visited_here: list[Folder] = [folder]
        stack = [folder]
        while stack:
            n = stack.pop()
            for child in n.children:
                child.parent = n  # уверенность в актуальности
                visited_here.append(child)
                stack.append(child)

        # Путь каждой папки от корня.
        for f in visited_here:
            nodes = [f]
            p = f.parent
            while p is not None:
                nodes.append(p)
                p = p.parent
            path = "/".join(reversed([n.name for n in nodes]))
            # Обновляем файлы, лежащие прямо в этой папке.
            session.execute(
                FileItem.__table__.update()
                .where(FileItem.folder_id == f.id, FileItem.user_id == user_id)
                .values(folder=path)
            )

    def move_folder(
        self, folder_id: str, user_id: int, new_parent_id: str | None
    ) -> Folder | None:
        """Переместить папку в другую родительскую (None — корень)."""
        with self.session() as s:
            folder = s.scalar(
                select(Folder).where(
                    Folder.id == folder_id,
                    Folder.user_id == user_id,
                )
            )
            if folder is None:
                return None
            # Запрет перемещения в собственную ветку (цикл).
            if new_parent_id is not None:
                p = s.get(Folder, new_parent_id)
                if p is None or p.user_id != user_id:
                    return None
                cursor = p
                while cursor is not None:
                    if cursor.id == folder_id:
                        raise ValueError("Нельзя переместить папку в её собственную ветку")
                    cursor = cursor.parent
            folder.parent_id = new_parent_id
            folder.parent = s.get(Folder, new_parent_id) if new_parent_id else None
            self._recompute_subtree_paths(s, folder, user_id)
            return folder

    def delete_folder(self, folder_id: str, user_id: int) -> bool:
        """Удалить папку и всё её поддерево.

        Файлы, лежащие в поддереве, переносятся в корень (folder_id=NULL,
        folder=""), т.к. их данные сохраняются. Папки удаляются каскадом.
        """
        subtree_ids = self.folder_subtree_ids(folder_id, user_id)
        if not subtree_ids:
            return False
        with self.session() as s:
            # Отвязываем файлы поддерева: возвращаем в корень.
            s.execute(
                FileItem.__table__.update()
                .where(
                    FileItem.user_id == user_id,
                    FileItem.folder_id.in_(subtree_ids),
                )
                .values(folder="", folder_id=None)
            )
            s.execute(
                delete(Folder).where(
                    Folder.id.in_(subtree_ids),
                    Folder.user_id == user_id,
                )
            )
            return True

    def folder_subtree_ids(self, folder_id: str, user_id: int) -> set[str]:
        """Множество id папки и всех её потомков (для владельца)."""
        with self.session() as s:
            root = s.scalar(
                select(Folder).where(
                    Folder.id == folder_id,
                    Folder.user_id == user_id,
                )
            )
            if root is None:
                return set()
            ids: set[str] = {root.id}
            stack = [root]
            while stack:
                n = stack.pop()
                for child in n.children:
                    ids.add(child.id)
                    stack.append(child)
            return ids

    def ensure_folder_by_path(
        self, user_id: int, path: str
    ) -> str | None:
        """Найти или создать папку по строковому пути (mkdir -p).

        Возвращает folder_id конечной папки или None, если путь пуст/корень.
        Каждый сегмент пути нормализуется и создаётся при необходимости.
        """
        path = (path or "").strip().strip("/").replace("\\", "/")
        if not path:
            return None
        segments = [p for p in path.split("/") if p]
        if not segments:
            return None
        parent_id: str | None = None
        with self.session() as s:
            for seg in segments:
                seg = seg.strip()
                if not seg:
                    continue
                folder = s.scalar(
                    select(Folder).where(
                        Folder.user_id == user_id,
                        Folder.parent_id == parent_id,
                        Folder.name == seg,
                    )
                )
                if folder is None:
                    folder = Folder(user_id=user_id, parent_id=parent_id, name=seg)
                    s.add(folder)
                    s.flush()
                parent_id = folder.id
            return parent_id

    def set_file_folder_by_path(
        self, user_id: int, file_id: str, path: str
    ) -> None:
        """Назначить файлу папку по пути (создаёт недостающие, sync-путь)."""
        folder_id = self.ensure_folder_by_path(user_id, path)
        path_norm = (path or "").strip().strip("/").replace("\\", "/")
        with self.session() as s:
            s.execute(
                FileItem.__table__.update()
                .where(
                    FileItem.id == file_id,
                    FileItem.user_id == user_id,
                )
                .values(folder=path_norm, folder_id=folder_id)
            )

    def resolve_path(
        self, user_id: int, path: str
    ) -> tuple[str, str | None, str | None] | None:
        """Единый резолвер пути → объект.

        Принимает нормализованный строковый путь вида `a/b` или `a/b/file.txt`
        (без ведущего `/`) и возвращает:
          - `("folder", folder_id, None)` — если путь указывает на папку;
          - `("file", None, file_id)` — если путь указывает на файл;
          - `None` — если объекта по пути нет.
        Пустой/корневой путь резолвится в корень как `("folder", None, None)`.

        Сначала ищет по дереву папок (канонический источник `folder_id`),
        затем — по денормализованной строке `FileItem.folder` (фолбэк для
        файлов, загруженных до появления дерева или без folder_id).
        """
        path = (path or "").strip().strip("/").replace("\\", "/")
        if not path:
            return ("folder", None, None)
        segments = [p for p in path.split("/") if p]
        if not segments:
            return ("folder", None, None)

        with self.session() as s:
            # Ищем папку по полному пути рекурсивно (учёт дерева).
            cur_parent: str | None = None
            folder_id: str | None = None
            for seg in segments:
                folder = s.scalar(
                    select(Folder).where(
                        Folder.user_id == user_id,
                        Folder.parent_id == cur_parent,
                        Folder.name == seg,
                    )
                )
                if folder is None:
                    folder_id = None
                    break
                folder_id = folder.id
                cur_parent = folder.id
            if folder_id is not None:
                return ("folder", folder_id, None)

            # Файл: имя — последний сегмент, папка — остальной путь.
            file_name = segments[-1]
            folder_path = "/".join(segments[:-1])
            file = s.scalar(
                select(FileItem).where(
                    FileItem.user_id == user_id,
                    FileItem.folder == folder_path,
                    FileItem.name == file_name,
                )
            )
            if file is not None:
                return ("file", None, file.id)
            return None

    def move_file(
        self, file_id: str, user_id: int, new_folder_id: str | None
    ) -> FileItem | None:
        """Переместить файл в другую папку (None — корень).

        Обновляет каноническую ссылку `folder_id` и денормализованную строку
        `folder`, чтобы `GET /files?folder=` и резолвер путей оставались
        согласованными.
        """
        with self.session() as s:
            item = s.scalar(
                select(FileItem).where(
                    FileItem.id == file_id,
                    FileItem.user_id == user_id,
                )
            )
            if item is None:
                return None
            if new_folder_id is not None:
                folder = s.scalar(
                    select(Folder).where(
                        Folder.id == new_folder_id,
                        Folder.user_id == user_id,
                    )
                )
                if folder is None:
                    return None
                new_path = self.folder_path(new_folder_id, user_id)
            else:
                new_path = ""
            item.folder_id = new_folder_id
            item.folder = new_path
            return item

    def file_item(self, file_id: str, user_id: int) -> FileItem | None:
        return self._get_owned(FileItem, file_id, user_id)

    def rename_file(
        self, file_id: str, user_id: int, new_name: str
    ) -> FileItem | None:
        """Переименовать файл (обновляет только имя, путь/папку не трогает)."""
        new_name = (new_name or "").strip().replace("/", "").replace("\\", "")
        if not new_name:
            raise ValueError("Имя файла не может быть пустым")
        with self.session() as s:
            item = s.scalar(
                select(FileItem).where(
                    FileItem.id == file_id,
                    FileItem.user_id == user_id,
                )
            )
            if item is None:
                return None
            item.name = new_name
            return item

    def dav_children(
        self, user_id: int, folder_id: str | None
    ) -> list[tuple[str, str, str | None, str | None, int, dt.datetime]]:
        """Дети папки/корня для WebDAV-PROPFIND.

        Возвращает список кортежей
          `(kind, name, folder_id, file_id, size, created_at)`
        где kind — "folder" или "file". Для папки size=0.
        Выбирает и вложенные папки (по parent_id), и файлы (по folder_id).
        """
        out: list[tuple[str, str, str | None, str | None, int, dt.datetime]] = []
        with self.session() as s:
            subfolders = s.scalars(
                select(Folder).where(
                    Folder.user_id == user_id,
                    Folder.parent_id == folder_id,
                ).order_by(Folder.name)
            ).all()
            for fld in subfolders:
                out.append(("folder", fld.name, fld.id, None, 0, fld.created_at))
            files = s.scalars(
                select(FileItem).where(
                    FileItem.user_id == user_id,
                    FileItem.folder_id == folder_id,
                ).order_by(FileItem.name)
            ).all()
            for fi in files:
                out.append(("file", fi.name, None, fi.id, fi.size, fi.created_at))
        return out

    def get_file_with_nodes(
        self, file_id: str, user_id: int
    ) -> tuple[FileItem | None, list[FileNode]]:
        """Прочитать файл и все его части в одной транзакции.

        Используется при получении файла (fetch): гарантирует согласованное
        чтение FileItem и FileNode — между двумя отдельными запросами части
        не могут «исчезнуть» или измениться.
        """
        with self.session() as s:
            item = s.scalar(
                select(FileItem).where(
                    FileItem.id == file_id,
                    FileItem.user_id == user_id,
                )
            )
            if item is None:
                return None, []
            stmt = (
                select(FileNode)
                .where(FileNode.file_item_id == file_id)
                .order_by(FileNode.position)
            )
            return item, list(s.scalars(stmt))

    def file_nodes(self, file_item_id: str, user_id: int) -> list[FileNode]:
        """Части файла, принадлежащего пользователю (через владельца FileItem)."""
        _, nodes = self.get_file_with_nodes(file_item_id, user_id)
        return nodes

    def account_nodes(self, account_id: int, user_id: int) -> list[FileNode]:
        """Все части, размещённые в аккаунте пользователя."""
        if self.account(account_id, user_id) is None:
            return []
        with self.session() as s:
            stmt = (
                select(FileNode)
                .where(FileNode.account_id == account_id)
                .order_by(FileNode.file_item_id, FileNode.position)
            )
            return list(s.scalars(stmt))

    def list_accounts_except(self, user_id: int, exclude_account_id: int) -> list[Account]:
        """Аккаунты пользователя, кроме указанного (для переноса частей)."""
        with self.session() as s:
            stmt = (
                select(Account)
                .where(
                    Account.user_id == user_id,
                    Account.id != exclude_account_id,
                )
                .order_by(Account.id)
            )
            return list(s.scalars(stmt))

    def set_account_available(
        self,
        account_id: int,
        user_id: int,
        available: bool | None,
        last_error: str | None = None,
    ) -> None:
        """Записать метку доступности аккаунта (available/last_checked_at/last_error).

        Вызывается фоновой проверкой, кнопкой «Проверить/перепроверить» и при
        сбое аккаунта во время загрузки/выгрузки. Авто-коммит через сессию.
        """
        now = dt.datetime.now(dt.UTC)
        with self.session() as s:
            account = s.get(Account, account_id)
            if account is None or account.user_id != user_id:
                return
            account.available = available
            account.last_checked_at = now
            account.last_error = last_error

    def list_accounts_needing_probe(
        self, max_age_seconds: float
    ) -> list[tuple[Account, int]]:
        """Аккаунты, требующие повторной проверки доступности (для watcher).

        Возвращает пары (Account, user_id) для включённых аккаунтов, чьи
        `available` неизвестен (None) или `last_checked_at` старше
        `max_age_seconds`. Обрабатываются только те, у кого не заполнен
        ключ доступа (см. watcher) — здесь отбор по времени/пустоте метки,
        чтобы фоновый проход не дёргал всё подряд каждый цикл.
        """
        threshold = dt.datetime.now(dt.UTC) - dt.timedelta(
            seconds=max_age_seconds
        )
        with self.session() as s:
            stmt = (
                select(Account)
                .where(
                    Account.enabled.is_(True),
                    or_(
                        Account.available.is_(None),
                        Account.last_checked_at.is_(None),
                        Account.last_checked_at < threshold,
                    ),
                )
                .order_by(Account.id)
            )
            return [(a, a.user_id) for a in s.scalars(stmt)]

    def count_nodes_for_account(self, account_id: int) -> int:
        """Количество частей файлов, размещённых в аккаунте."""
        with self.session() as s:
            return int(
                s.scalar(
                    select(func.count(FileNode.id)).where(
                        FileNode.account_id == account_id
                    )
                )
                or 0
            )

    def count_nodes_for_accounts(self, user_id: int) -> dict[int, int]:
        """Число частей по каждому аккаунту пользователя одним запросом.

        Используется для списка аккаунтов (вместо N отдельных COUNT-запросов)
        и для балансировки переноса частей. Возвращает {account_id: nodes_count}.
        """
        with self.session() as s:
            rows = s.execute(
                select(FileNode.account_id, func.count(FileNode.id))
                .join(Account, Account.id == FileNode.account_id)
                .where(Account.user_id == user_id)
                .group_by(FileNode.account_id)
            ).all()
            return {account_id: count for account_id, count in rows}

    def file_items_with_nodes_in_account(
        self, account_id: int, user_id: int
    ) -> list[FileItem]:
        """Файлы пользователя, у которых есть хотя бы одна часть в аккаунте."""
        with self.session() as s:
            stmt = (
                select(FileItem)
                .join(FileNode, FileNode.file_item_id == FileItem.id)
                .where(
                    FileItem.user_id == user_id,
                    FileNode.account_id == account_id,
                )
                .order_by(FileItem.id)
                .distinct()
            )
            return list(s.scalars(stmt))

    def create_upload_task(
        self, user_id: int, name: str, replication: str
    ) -> UploadTask:
        """Создать фоновую задачу загрузки файла (pending)."""
        with self.session() as s:
            task = UploadTask(
                user_id=user_id,
                name=name,
                replication=replication,
                status="pending",
            )
            s.add(task)
            s.flush()
            return task

    def fail_stuck_upload_tasks(self) -> list[int]:
        """Пометить «зависшие» фоновые задачи загрузки как failed.

        Задачи со статусом `pending`/`running` не должны оставаться такими
        после перезапуска сервера (воркер уже не завершится). Возвращает
        список task_id, для которых нужно очистить temp-файлы.
        """
        stuck: list[UploadTask] = []
        with self.session() as s:
            stuck = list(
                s.scalars(
                    select(UploadTask).where(
                        UploadTask.status.in_(("pending", "running"))
                    )
                )
            )
            task_ids = [t.id for t in stuck]
            for t in stuck:
                t.status = "failed"
                t.error = "Задача прервана из-за перезапуска сервера"
            s.flush()
        return task_ids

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
        with self.session() as s:
            task = s.scalar(
                select(UploadTask).where(
                    UploadTask.id == task_id,
                    UploadTask.user_id == user_id,
                )
            )
            if task is None:
                return
            if status is not None:
                task.status = status
            if processed_chunks is not None:
                task.processed_chunks = processed_chunks
            if file_item_id is not None:
                task.file_item_id = file_item_id
            if error is not None:
                task.error = error

    def upload_task(self, task_id: int, user_id: int) -> UploadTask | None:
        """Задача загрузки пользователя (по task_id + владельцу)."""
        with self.session() as s:
            return s.scalar(
                select(UploadTask).where(
                    UploadTask.id == task_id,
                    UploadTask.user_id == user_id,
                )
            )

    def count_active_upload_tasks(self, user_id: int) -> int:
        """Число активных (pending/running) задач загрузки пользователя.

        Используется для ограничения одновременных загрузок на пользователя
        (см. AppSettings.max_active_uploads_per_user).
        """
        with self.session() as s:
            return int(
                s.scalar(
                    select(func.count(UploadTask.id)).where(
                        UploadTask.user_id == user_id,
                        UploadTask.status.in_(("pending", "running")),
                    )
                )
                or 0
            )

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
        """Записать в журнал одну попытку сохранить часть файла в хранилище.

        Используется для анализа таймаутов и других проблем загрузки:
        каждая попытка (включая фолбэк-перевыбор драйвера) фиксируется
        отдельной строкой с драйвером, статусом, ошибкой и длительностью.
        """
        with self.session() as s:
            s.add(
                UploadLog(
                    user_id=user_id,
                    file_item_id=file_item_id,
                    position=position,
                    account_id=account_id,
                    driver=driver,
                    status=status,
                    attempt=attempt,
                    error=error[:1024],
                    duration_ms=duration_ms,
                )
            )

    # -- Публичные ссылки ----------------------------------------------------

    def create_public_link(
        self,
        user_id: int,
        file_id: str,
        token: str,
        account_passwords_cipher: str = "",
    ) -> PublicLink:
        """Создать публичную ссылку на скачивание файла."""
        with self.session() as s:
            link = PublicLink(
                user_id=user_id,
                file_id=file_id,
                token=token,
                account_passwords_cipher=account_passwords_cipher,
            )
            s.add(link)
            s.flush()
            s.refresh(link)
            return link

    def public_link_owned(
        self, link_id: int, user_id: int
    ) -> PublicLink | None:
        """Ссылка по id, принадлежащая пользователю."""
        with self.session() as s:
            return s.scalar(
                select(PublicLink).where(
                    PublicLink.id == link_id,
                    PublicLink.user_id == user_id,
                )
            )

    def list_public_links(self, user_id: int) -> list[PublicLink]:
        """Все публичные ссылки пользователя (новые первыми)."""
        with self.session() as s:
            return list(
                s.scalars(
                    select(PublicLink)
                    .where(PublicLink.user_id == user_id)
                    .order_by(PublicLink.created_at.desc())
                )
            )

    def public_link_by_token(
        self, token: str
    ) -> PublicLink | None:
        """Активная (не отозванная) публичная ссылка по токену.

        Не фильтрует по владельцу — используется анонимным запросом
        для скачивания файла по ссылке.
        """
        with self.session() as s:
            return s.scalar(
                select(PublicLink).where(
                    PublicLink.token == token,
                    PublicLink.disabled == False,
                )
            )

    def revoke_public_link(self, link_id: int, user_id: int) -> bool:
        """Отозвать публичную ссылку владельца. Возвращает, затронул ли запись."""
        with self.session() as s:
            link = s.scalar(
                select(PublicLink).where(
                    PublicLink.id == link_id,
                    PublicLink.user_id == user_id,
                )
            )
            if link is None:
                return False
            link.disabled = True
            return True

    def record_share_download(
        self,
        link_id: int,
        user_id: int,
        ip: str = "",
        user_agent: str = "",
        referer: str = "",
    ) -> None:
        """Записать в журнал факт скачивания файла по публичной ссылке."""
        with self.session() as s:
            s.add(ShareDownload(
                link_id=link_id,
                user_id=user_id,
                ip=ip,
                user_agent=user_agent,
                referer=referer,
            ))

    def list_share_downloads(
        self, link_id: int, user_id: int, limit: int = 200
    ) -> list[ShareDownload]:
        """Журнал скачиваний по ссылке, видимый только её владельцу.

        Фильтрует по user_id, чтобы владелец видел только свою ссылку.
        """
        with self.session() as s:
            return list(
                s.scalars(
                    select(ShareDownload)
                    .join(PublicLink, ShareDownload.link_id == PublicLink.id)
                    .where(
                        ShareDownload.link_id == link_id,
                        PublicLink.user_id == user_id,
                        ShareDownload.user_id == user_id,
                    )
                    .order_by(ShareDownload.downloaded_at.desc())
                    .limit(limit)
                )
            )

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
        if expires_at is None:
            expires_at = dt.datetime.now(dt.UTC) + dt.timedelta(days=825)
        with self.session() as s:
            cert = ClientCertificate(
                user_id=user_id,
                fingerprint=fingerprint,
                user_key_cipher=user_key_cipher,
                label=label,
                expires_at=expires_at,
            )
            s.add(cert)
            s.flush()
            s.refresh(cert)
            return cert

    def client_certificate_by_fingerprint(
        self, fingerprint: str
    ) -> ClientCertificate | None:
        """Активный (не отозванный) клиентский сертификат по отпечатку.

        Используется при авторизации WebDAV по предъявленному сертификату
        (mTLS). Просроченные и отозванные не возвращаются.
        """
        with self.session() as s:
            now = dt.datetime.now(dt.UTC)
            return s.scalar(
                select(ClientCertificate).where(
                    ClientCertificate.fingerprint == fingerprint,
                    ClientCertificate.revoked == False,
                    ClientCertificate.expires_at > now,
                )
            )

    def client_certificate_owned(
        self, cert_id: int, user_id: int
    ) -> ClientCertificate | None:
        """Сертификат по id, принадлежащий пользователю."""
        with self.session() as s:
            return s.scalar(
                select(ClientCertificate).where(
                    ClientCertificate.id == cert_id,
                    ClientCertificate.user_id == user_id,
                )
            )

    def list_client_certificates(self, user_id: int) -> list[ClientCertificate]:
        """Все клиентские сертификаты пользователя (новые первыми)."""
        with self.session() as s:
            return list(
                s.scalars(
                    select(ClientCertificate)
                    .where(ClientCertificate.user_id == user_id)
                    .order_by(ClientCertificate.issued_at.desc())
                )
            )

    def revoke_client_certificate(self, cert_id: int, user_id: int) -> bool:
        """Отозвать клиентский сертификат владельца."""
        with self.session() as s:
            cert = s.scalar(
                select(ClientCertificate).where(
                    ClientCertificate.id == cert_id,
                    ClientCertificate.user_id == user_id,
                )
            )
            if cert is None:
                return False
            cert.revoked = True
            return True
"""Работа с базой данных через SQLAlchemy 2.0 (PostgreSQL).

`Database` — тонкое ядро БД: движок, сессия с повторным подключением,
создание схемы и общие хелперы. Вся доменная логика вынесена в
репозитории (`repos/`), собранные в `Repos`; доступ к данным ведётся
через `db.repos.<домен>.<метод>` (например `db.repos.users.by_username`).

Все запросы к данным пользователя фильтруются по user_id — изоляция
между пользователями обеспечивается на уровне доступа к данным.
"""

from __future__ import annotations

import time
from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import URL, Engine
from sqlalchemy.exc import DBAPIError, DisconnectionError, InterfaceError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import Base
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
    """Тонкое ядро БД: движок, сессия, повтор соединения, общие хелперы.

    Доменной логики здесь нет — она живёт в репозиториях (`self.repos`,
    см. `dsc_vfs_solvent.repos.Repos`). Этот класс владеет только движком
    и сессией, которые репозитории переиспользуют (DRY), и не знает
    ни о доменных таблицах, ни о пользовательских операциях (SRP).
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

    # -- Общие хелперы (переиспользуются репозиториями, DRY) ---------------

    @staticmethod
    def _insert(session: Session, obj) -> int:
        """Добавить объект в сессию, вернуть его первичный ключ."""
        session.add(obj)
        session.flush()
        return obj.id  # type: ignore[no-any-return]

    def _get_owned(self, model: type, item_id, user_id):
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
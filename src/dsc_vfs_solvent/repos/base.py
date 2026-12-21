"""Базовый класс доменного репозитория.

Каждый репозиторий — объект одного домена БД: принимает тонкое ядро БД
(`Database`, объект с методом `session()`), которое владеет движком, сессией
и повтором соединения, и содержит только операции над своими таблицами.
Общие хелперы (`_insert`, `_get_owned`, `_get`) живут в ядре и не
дублируются (DRY).
"""

from __future__ import annotations

from collections.abc import Iterator

from sqlalchemy.orm import Session


class BaseRepo:
    """Общая обвязка репозиториев: доступ к сессии и ядру БД."""

    def __init__(self, db) -> None:
        self._db = db

    def session(self) -> Iterator[Session]:
        """Сессия из общего ядра (движок, повтор соединения там же)."""
        return self._db.session()

    def _insert(self, session: Session, obj) -> int:
        """Добавить объект в сессию, вернуть его первичный ключ (DRY)."""
        return self._db._insert(session, obj)

    def _get_owned(self, model: type, item_id, user_id):
        """Найти объект по id, принадлежащий пользователю (делегирует ядру)."""
        return self._db._get_owned(model, item_id, user_id)

    def _get(self, model: type, item_id):
        """Получить объект по первичному ключу в управляемой сессии."""
        return self._db.get(model, item_id)

    def _add_and_refresh(self, session: Session, obj):
        """Добавить объект в сессию, flush и обновить его свежими данными (refresh).

        Единый способ создания с авто-получением первичного ключа и
        сгенерированных значений (например `id`/даты), используемый
        репозиториями (folders/shares/certs/tasks).
        """
        session.add(obj)
        session.flush()
        session.refresh(obj)
        return obj
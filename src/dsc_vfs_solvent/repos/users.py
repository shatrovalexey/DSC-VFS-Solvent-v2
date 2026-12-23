"""Репозиторий `User`: пользователи, баны, администраторы.

Один домен БД — таблица `users`. Сессия берётся из общего ядра
(`db.session()` — движок, повтор и управление транзакцией там, не дублируем).
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import delete, func, select

from dsc_vfs_solvent.models import AuthToken, User, VerificationCode
from dsc_vfs_solvent.repos.base import BaseRepo


class UserRepo(BaseRepo):
    """Операции над таблицей `users`."""

    def by_username(self, username: str) -> User | None:
        """Пользователь по e-mail (username)."""
        with self.session() as s:
            return s.scalar(select(User).where(User.username == username))

    def by_id(self, user_id: int) -> User | None:
        """Пользователь по первичному ключу."""
        return self._get(User, user_id)

    def create(
        self,
        username: str,
        password_hash: str,
        key_cipher: str = "",
        is_admin: bool = False,
        email_confirmed: bool = True,
    ) -> User:
        """Создать пользователя (по умолчанию email подтверждён)."""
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
        result = self._get(User, user_id)
        if result is None:
            raise RuntimeError("Не удалось создать пользователя")
        return result

    def list(self, query: str | None = None) -> list[User]:
        """Список всех пользователей (для администратора), с поиском по имени."""
        with self.session() as s:
            stmt = select(User)
            if query:
                stmt = stmt.where(User.username.ilike(f"%{query}%"))
            return list(s.scalars(stmt.order_by(User.id)))

    def set_banned(self, user_id: int, banned: bool) -> User | None:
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
        return self._get(User, user_id)

    def expire_bans(self) -> int:
        """Автоматически снять баны, у которых наступил срок (начало месяца).

        Бан снимается в первый день месяца, следующего за месяцем установки,
        даже если до конца месяца оставался 1 день.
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

    def delete(self, user_id: int) -> None:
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

    def count(self) -> int:
        """Количество пользователей (для назначения первого администратора)."""
        with self.session() as s:
            return int(s.scalar(select(func.count(User.id))) or 0)
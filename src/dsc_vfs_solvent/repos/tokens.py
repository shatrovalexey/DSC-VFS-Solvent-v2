"""Репозиторий `AuthToken`: токены доступа (Bearer).

Сессия берётся из общего ядра (`db.session()` — движок, повтор и управление
транзакцией там, не дублируем).
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import delete, select

from dsc_vfs_solvent.models import AuthToken, User
from dsc_vfs_solvent.repos.base import BaseRepo


class TokenRepo(BaseRepo):
    """Операции над таблицей `auth_tokens`."""

    def create(self, user_id: int, token_hash: str, ttl: int) -> AuthToken:
        """Создать токен доступа со сроком действия ttl секунд.

        ttl передаётся из AppSettings.token_ttl_seconds (обязателен) — единый
        источник срока действия токена определён в settings.py; значение не
        зашито здесь, чтобы не дублировать константу.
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
        result = self._get(AuthToken, token_id)
        if result is None:
            raise RuntimeError("Не удалось создать токен")
        return result

    def user_by_token_hash(self, token_hash: str) -> User | None:
        """Владелец активного (не истёкшего) токена по его хешу."""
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

    def revoke(self, token_hash: str) -> None:
        """Отозвать токен по его хешу."""
        with self.session() as s:
            s.execute(delete(AuthToken).where(AuthToken.token_hash == token_hash))
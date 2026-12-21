"""Репозиторий `Account`: учётные записи хранилищ.

Один домен БД — таблица `accounts` (плюс счётчики принадлежащих им частей
через `FileNode`). Сессия берётся из общего ядра.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import func, select

from dsc_vfs_solvent.models import Account, FileNode
from dsc_vfs_solvent.repos.base import BaseRepo


class AccountRepo(BaseRepo):
    """Операции над таблицей `accounts`."""

    def get(self, account_id: int, user_id: int) -> Account | None:
        """Аккаунт пользователя по id (проверяет владельца)."""
        return self._get_owned(Account, account_id, user_id)

    def list(self, user_id: int) -> list[Account]:
        """Все аккаунты пользователя (по id)."""
        with self.session() as s:
            return list(
                s.scalars(
                    select(Account)
                    .where(Account.user_id == user_id)
                    .order_by(Account.id)
                )
            )

    def list_except(self, user_id: int, exclude_account_id: int) -> list[Account]:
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

    def set_available(
        self,
        account_id: int,
        user_id: int,
        available: bool | None,
        last_error: str | None = None,
    ) -> None:
        """Записать метку доступности аккаунта (available/checked_at/error).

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

    def count_nodes(self, account_id: int) -> int:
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

    def count_nodes_all(self, user_id: int) -> dict[int, int]:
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
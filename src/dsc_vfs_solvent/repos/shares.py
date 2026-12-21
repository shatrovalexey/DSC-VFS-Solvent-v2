"""Репозиторий публичных ссылок (`PublicLink`) и их журнала скачиваний.

Один домен БД — таблицы `public_links` и `share_downloads`. Сессия берётся
из общего ядра.
"""

from __future__ import annotations

from sqlalchemy import select

from dsc_vfs_solvent.models import PublicLink, ShareDownload
from dsc_vfs_solvent.repos.base import BaseRepo


class ShareRepo(BaseRepo):
    """Публичные ссылки и журнал их скачиваний."""

    def create(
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

    def owned(self, link_id: int, user_id: int) -> PublicLink | None:
        """Ссылка по id, принадлежащая пользователю."""
        with self.session() as s:
            return s.scalar(
                select(PublicLink).where(
                    PublicLink.id == link_id,
                    PublicLink.user_id == user_id,
                )
            )

    def list_for_user(self, user_id: int) -> list[PublicLink]:
        """Все публичные ссылки пользователя (новые первыми)."""
        with self.session() as s:
            return list(
                s.scalars(
                    select(PublicLink)
                    .where(PublicLink.user_id == user_id)
                    .order_by(PublicLink.created_at.desc())
                )
            )

    def by_token(self, token: str) -> PublicLink | None:
        """Активная (не отозванная) публичная ссылка по токену.

        Не фильтрует по владельцу — используется анонимным запросом
        для скачивания файла по ссылке.
        """
        with self.session() as s:
            return s.scalar(
                select(PublicLink).where(
                    PublicLink.token == token,
                    PublicLink.disabled.is_(False),
                )
            )

    def revoke(self, link_id: int, user_id: int) -> bool:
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

    def record_download(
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

    def list_downloads(
        self, link_id: int, user_id: int, limit: int = 200
    ) -> list[ShareDownload]:
        """Журнал скачиваний по ссылке, видимый только её владельцу."""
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
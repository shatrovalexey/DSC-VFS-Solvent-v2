"""Репозиторий `FileNode`: части файлов и их размещение по аккаунтам.

Один домен БД — таблица `file_nodes` (плюс журнал попыток загрузки частей
`UploadLog`). Сессия берётся из общего ядра.
"""

from __future__ import annotations

from sqlalchemy import select

from dsc_vfs_solvent.models import Account, FileItem, FileNode, UploadLog
from dsc_vfs_solvent.repos.base import BaseRepo


class NodeRepo(BaseRepo):
    """Операции над таблицей `file_nodes`."""

    def with_file(self, file_id: str, user_id: int) -> tuple[FileItem | None, list[FileNode]]:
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

    def for_file(self, file_item_id: str, user_id: int) -> list[FileNode]:
        """Части файла, принадлежащего пользователю (через владельца FileItem)."""
        _, nodes = self.with_file(file_item_id, user_id)
        return nodes

    def for_account(self, account_id: int, user_id: int) -> list[FileNode]:
        """Все части, размещённые в аккаунте пользователя."""
        if self._get_owned(Account, account_id, user_id) is None:
            return []
        with self.session() as s:
            stmt = (
                select(FileNode)
                .where(FileNode.account_id == account_id)
                .order_by(FileNode.file_item_id, FileNode.position)
            )
            return list(s.scalars(stmt))

    def file_items_in_account(self, account_id: int, user_id: int) -> list[FileItem]:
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

        Используется для анализа таймаутов: каждая попытка (включая
        фолбэк-перевыбор драйвера) фиксируется отдельной строкой.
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
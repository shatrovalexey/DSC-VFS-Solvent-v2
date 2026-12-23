"""Репозиторий `FileItem`: файлы пользователя.

Один домен БД — таблица `file_items` (плюс журнал попыток загрузки частей
`UploadLog`). Сессия берётся из общего ядра.
"""

from __future__ import annotations

from sqlalchemy import select

from dsc_vfs_solvent.models import FileItem
from dsc_vfs_solvent.repos.base import BaseRepo


class FileRepo(BaseRepo):
    """Операции над таблицей `file_items`."""

    def get(self, file_id: str, user_id: int) -> FileItem | None:
        """Файл пользователя по id (проверяет владельца)."""
        return self._get_owned(FileItem, file_id, user_id)

    def list(
        self, user_id: int, limit: int = 100, offset: int = 0,
        folder: str | None = None,
    ) -> list[FileItem]:
        """Список файлов пользователя, опционально фильтрованных по папке."""
        with self.session() as s:
            stmt = select(FileItem).where(FileItem.user_id == user_id)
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

    def rename(self, file_id: str, user_id: int, new_name: str) -> FileItem | None:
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
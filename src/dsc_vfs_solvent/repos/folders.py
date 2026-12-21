"""Репозиторий `Folder`: дерево папок пользователя.

Один домен БД — таблица `folders` и её связь с вложенными файлами
(`FileItem.folder_id` / денормализованная строка `folder`). Сессия берётся
из общего ядра.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import delete, select

from dsc_vfs_solvent.models import FileItem, Folder
from dsc_vfs_solvent.repos.base import BaseRepo


class FolderRepo(BaseRepo):
    """Операции над деревом папок."""

    def get(self, folder_id: str, user_id: int) -> Folder | None:
        """Папка пользователя по id (проверяет владельца)."""
        with self.session() as s:
            return s.scalar(
                select(Folder).where(
                    Folder.id == folder_id,
                    Folder.user_id == user_id,
                )
            )

    def path(self, folder_id: str, user_id: int) -> str:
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

    def create(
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

    def rename(self, folder_id: str, user_id: int, new_name: str) -> Folder | None:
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

    def move(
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

    def delete(self, folder_id: str, user_id: int) -> bool:
        """Удалить папку и всё её поддерево.

        Файлы, лежащие в поддереве, переносятся в корень (folder_id=NULL,
        folder=""), т.к. их данные сохраняются. Папки удаляются каскадом.
        """
        subtree_ids = self.subtree_ids(folder_id, user_id)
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

    def subtree_ids(self, folder_id: str, user_id: int) -> set[str]:
        """id папки и всех потомков (для владельца)."""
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

    def ensure_by_path(self, user_id: int, path: str) -> str | None:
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

    def set_file_folder_by_path(self, user_id: int, file_id: str, path: str) -> None:
        """Назначить файлу папку по пути (создаёт недостающие, sync-путь)."""
        folder_id = self.ensure_by_path(user_id, path)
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

    def resolve_path(self, user_id: int, path: str):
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

    def move_file(self, file_id: str, user_id: int, new_folder_id: str | None) -> FileItem | None:
        """Переместить файл в другую папку (None — корень)."""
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
                new_path = self.path(new_folder_id, user_id)
            else:
                new_path = ""
            item.folder_id = new_folder_id
            item.folder = new_path
            return item

    def dav_children(
        self, user_id: int, folder_id: str | None
    ) -> list[tuple[str, str, str | None, str | None, int, dt.datetime]]:
        """Дети папки/корня для WebDAV-PROPFIND.

        Возвращает список кортежей
          `(kind, name, folder_id, file_id, size, created_at)`
        где kind — "folder" или "file". Для папки size=0.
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

    def _recompute_subtree_paths(self, session, folder: Folder, user_id: int) -> None:
        """Пересчитать денормализованные `FileItem.folder` для папки и потомков.

        Вызывается после переименования/перемещения папки: обновляет строковые
        пути всех файлов под папкой, чтобы `GET /files?folder=` оставался
        согласованным с деревом.
        """
        visited_here: list[Folder] = [folder]
        stack = [folder]
        while stack:
            n = stack.pop()
            for child in n.children:
                child.parent = n  # уверенность в актуальности
                visited_here.append(child)
                stack.append(child)

        for f in visited_here:
            nodes = [f]
            p = f.parent
            while p is not None:
                nodes.append(p)
                p = p.parent
            path = "/".join(reversed([n.name for n in nodes]))
            session.execute(
                FileItem.__table__.update()
                .where(FileItem.folder_id == f.id, FileItem.user_id == user_id)
                .values(folder=path)
            )
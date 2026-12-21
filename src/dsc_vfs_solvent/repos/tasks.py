"""Репозиторий `UploadTask`: фоновые задачи загрузки файлов.

Один домен БД — таблица `upload_tasks`. Сессия берётся из общего ядра.
"""

from __future__ import annotations

from sqlalchemy import func, select

from dsc_vfs_solvent.models import UploadTask
from dsc_vfs_solvent.repos.base import BaseRepo


class TaskRepo(BaseRepo):
    """Операции над фоновыми задачами загрузки."""

    def create(self, user_id: int, name: str, replication: str) -> UploadTask:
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

    def fail_stuck(self) -> list[int]:
        """Пометить «зависшие» задачи загрузки как failed.

        Задачи со статусом `pending`/`running` не должны оставаться такими
        после перезапуска сервера (воркер уже не завершится). Возвращает
        список task_id, для которых нужно очистить temp-файлы.
        """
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

    def update(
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

    def get(self, task_id: int, user_id: int) -> UploadTask | None:
        """Задача загрузки пользователя (по task_id + владельцу)."""
        with self.session() as s:
            return s.scalar(
                select(UploadTask).where(
                    UploadTask.id == task_id,
                    UploadTask.user_id == user_id,
                )
            )

    def count_active(self, user_id: int) -> int:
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
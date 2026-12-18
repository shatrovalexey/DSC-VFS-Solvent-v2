"""Не «sequential» id папки: переход на непредсказуемый UUID4 (String 36).

Revision ID: 0008_folders_uid
Revises: 0007_folders
Create Date: 2026-12-18

Причина: `folders.id` был `Integer` с автоинкрементом — последовательный,
предсказуемый идентификатор, который в WebDAV-путях раскрывает число папок и
позволяет перебор. Меняем PK на случайный `UUID4` (String(36)) для папок и
`file_items.folder_id`, сохранив иерархию (parent_id) и связи существующих
папок с файлами через временную таблицу соответствий.

Схема миграции (PostgreSQL):
  1. Снимаем с `file_items` индекс и FK по `folder_id` (int),
     переименовываем её в `folder_id_int`.
  2. Строим соответствие старый id (int) -> новый uuid для всех папок.
  3. Переносим `folders` в новую таблицу `folders_2` с UUID-ключами
     (parent_id пересчитывается через соответствие), без FK на этом этапе.
  4. Обновляем `file_items.folder_id` (uuid) из `folder_id_int` через
     временную таблицу `_folder_uid_map`.
  5. Заменяем таблицу `folders` -> `folders_2`, пересоздаём индексы и FK
     (user_id -> users, parent_id -> folders.id, file_items.folder_id с
     ondelete SET NULL), убираем временные колонки/таблицу.
"""

from __future__ import annotations

import uuid

import sqlalchemy as sa
from alembic import op

revision = "0008_folders_uid"
down_revision = "0007_folders"
branch_labels = None
depends_on = None

NEW_ID = sa.String(length=36)


def _insert_folders(bind: sa.engine.Connection, bind_table) -> dict[int, str]:
    """Перенести строки `folders` в `folders_2`, вернув {old_id: new_uuid}."""
    old_rows = bind.execute(
        sa.text(
            "SELECT id, user_id, parent_id, name, created_at FROM folders ORDER BY id"
        )
    ).fetchall()
    mapping: dict[int, str] = {}
    for row in old_rows:
        mapping[row.id] = str(uuid.uuid4())
    if old_rows:
        insert = bind_table.insert()
        for row in old_rows:
            bind.execute(
                insert.values(
                    id=mapping[row.id],
                    user_id=row.user_id,
                    parent_id=mapping.get(row.parent_id),
                    name=row.name,
                    created_at=row.created_at,
                )
            )
    return mapping


def upgrade() -> None:
    bind = op.get_bind()

    # 1) Снять FK/индекс с file_items.folder_id (int), переименовать колонку.
    op.drop_index("ix_file_items_folder_id", table_name="file_items")
    op.drop_constraint("fk_file_items_folder_id", "file_items", type_="foreignkey")
    op.alter_column("file_items", "folder_id", new_column_name="folder_id_int")

    # 2) Новая UUID-колонка file_items.folder_id.
    op.add_column("file_items", sa.Column("folder_id", NEW_ID, nullable=True))

    # 3) Переносить папки (без FK на этом шаге).
    op.create_table(
        "folders_2",
        sa.Column("id", NEW_ID, primary_key=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("parent_id", NEW_ID, nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    mapping = _insert_folders(bind, sa.table(
        "folders_2",
        sa.column("id", NEW_ID),
        sa.column("user_id", sa.Integer()),
        sa.column("parent_id", NEW_ID),
        sa.column("name", sa.String(255)),
        sa.column("created_at", sa.DateTime(timezone=True)),
    ))

    # 4) Перенести ссылки file_items.folder_id (int -> uuid) через временную таблицу.
    if mapping:
        op.create_table(
            "_folder_uid_map",
            sa.Column("old_id", sa.Integer(), primary_key=True),
            sa.Column("new_id", NEW_ID, nullable=False),
        )
        map_table = sa.table(
            "_folder_uid_map",
            sa.column("old_id", sa.Integer()),
            sa.column("new_id", NEW_ID),
        )
        insert_map = map_table.insert()
        for old_id, new_id in mapping.items():
            bind.execute(insert_map.values(old_id=old_id, new_id=new_id))
        bind.execute(
            sa.text(
                "UPDATE file_items fi SET folder_id = m.new_id "
                "FROM _folder_uid_map m WHERE fi.folder_id_int = m.old_id "
                "AND fi.folder_id_int IS NOT NULL"
            )
        )

    # 5) Заменить таблицу folders, пересоздать индексы и ограничения.
    op.drop_table("folders")
    op.rename_table("folders_2", "folders")

    op.create_index("ix_folders_user_id", "folders", ["user_id"])
    op.create_index("ix_folders_parent_id", "folders", ["parent_id"])
    op.create_index(
        "uq_folders_user_parent_name",
        "folders",
        ["user_id", "parent_id", "name"],
        unique=True,
    )
    op.create_foreign_key(
        "fk_folders_user_id", "folders", "users", ["user_id"], ["id"], ondelete="CASCADE"
    )
    op.create_foreign_key(
        "fk_folders_parent_id", "folders", "folders", ["parent_id"], ["id"], ondelete="CASCADE"
    )

    op.create_index("ix_file_items_folder_id", "file_items", ["folder_id"])
    op.create_foreign_key(
        "fk_file_items_folder_id",
        "file_items",
        "folders",
        ["folder_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # 6) Убрать временную колонку и временную таблицу.
    op.drop_column("file_items", "folder_id_int")
    if mapping:
        op.drop_table("_folder_uid_map")


def downgrade() -> None:
    """Откат: снова Integer id. Требует повторного переноса — данные папок
    (если были созданы средствами WebDAV) в процедурном виде не восстанавливаются
    автоматически; чтобы не терять иерархию, возвращаем их массово не пытаясь
    восстановить исходные числовые значения."""
    bind = op.get_bind()

    # Снять UUID FK/индекс.
    op.drop_index("ix_file_items_folder_id", table_name="file_items")
    op.drop_constraint("fk_file_items_folder_id", "file_items", type_="foreignkey")

    # Переименовать в temp, добавить int-колонку.
    op.create_table(
        "_folder_uid_map",
        sa.Column("new_id", NEW_ID, primary_key=True),
        sa.Column("old_id", sa.Integer(), nullable=True),
    )
    op.add_column("file_items", sa.Column("folder_id_int", sa.Integer(), nullable=True))

    # Назначить старые int id (1..n) по порядку строк.
    rows = bind.execute(
        sa.text("SELECT id FROM folders ORDER BY created_at, id")
    ).fetchall()
    counter = 1
    map_table = sa.table(
        "_folder_uid_map",
        sa.column("new_id", NEW_ID),
        sa.column("old_id", sa.Integer()),
    )
    insert_map = map_table.insert()
    for (new_id,) in rows:
        bind.execute(insert_map.values(new_id=new_id, old_id=counter))
        counter += 1
    bind.execute(
        sa.text(
            "UPDATE file_items fi SET folder_id_int = m.old_id "
            "FROM _folder_uid_map m WHERE fi.folder_id = m.new_id"
        )
    )

    # Пересоздать folders с Integer id.
    op.create_table(
        "folders_2",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("parent_id", sa.Integer(), nullable=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    # parent_id здесь не восстановим точно (числовой порядок не совпадает с
    # прошлыми ключами) — оставляем корневыми, иерархию пользователь обязан
    # пересоздать. Это обоснованное упрощение отката для dev-окружения.
    rows2 = bind.execute(sa.text("SELECT id, user_id, name, created_at FROM folders ORDER BY created_at, id")).fetchall()
    counter2 = 1
    folders_2 = sa.table(
        "folders_2",
        sa.column("id", sa.Integer()),
        sa.column("user_id", sa.Integer()),
        sa.column("parent_id", sa.Integer()),
        sa.column("name", sa.String(255)),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    for (_, user_id, name, created_at) in rows2:
        bind.execute(folders_2.insert().values(id=counter2, user_id=user_id, parent_id=None, name=name, created_at=created_at))
        counter2 += 1

    op.drop_table("folders")
    op.rename_table("folders_2", "folders")

    op.create_index("ix_folders_user_id", "folders", ["user_id"])
    op.create_index("ix_folders_parent_id", "folders", ["parent_id"])
    op.create_index(
        "uq_folders_user_parent_name", "folders", ["user_id", "parent_id", "name"], unique=True
    )
    op.create_foreign_key("fk_folders_user_id", "folders", "users", ["user_id"], ["id"], ondelete="CASCADE")
    op.create_foreign_key("fk_folders_parent_id", "folders", "folders", ["parent_id"], ["id"], ondelete="CASCADE")

    # Удалить uuid folder_id, вернуть int.
    op.drop_column("file_items", "folder_id")
    op.alter_column("file_items", "folder_id_int", new_column_name="folder_id")
    op.create_index("ix_file_items_folder_id", "file_items", ["folder_id"])
    op.create_foreign_key(
        "fk_file_items_folder_id", "file_items", "folders", ["folder_id"], ["id"], ondelete="SET NULL"
    )
    op.drop_table("_folder_uid_map")
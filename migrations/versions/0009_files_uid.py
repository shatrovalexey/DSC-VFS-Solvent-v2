"""Не «sequential» id файла: переход на непредсказуемый UUID4 (String 36).

Revision ID: 0009_files_uid
Revises: 0008_folders_uid
Create Date: 2026-12-18

Причина: `file_items.id` — `Integer` с автоинкрементом (последовательный,
предсказуемый идентификатор). Для однотипности с папками и чтобы файлы не
раскрывали число записей, меняем PK на случайный UUID4 (String 36) и переводим
связанные ссылки:
  - `file_nodes.file_item_id` (FK ON DELETE CASCADE)
  - `upload_tasks.file_item_id` (FK ON DELETE SET NULL)
  - `public_links.file_id` (FK ON DELETE CASCADE)

Данные (если есть) переносятся через временную таблицу соответствий
{old_id -> new_uuid}, как в 0008.
"""

from __future__ import annotations

import uuid

import sqlalchemy as sa
from alembic import op

revision = "0009_files_uid"
down_revision = "0008_folders_uid"
branch_labels = None
depends_on = None

NEW_ID = sa.String(length=36)


def upgrade() -> None:
    bind = op.get_bind()

    # 1) Перенести файлы в новую таблицу с UUID-ключами.
    op.create_table(
        "file_items_2",
        sa.Column("id", NEW_ID, primary_key=True),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=4096), nullable=False),
        sa.Column("folder", sa.String(length=1024), server_default="", nullable=False),
        sa.Column("folder_id", NEW_ID, nullable=True),
        sa.Column("size", sa.Integer(), server_default="0", nullable=False),
        sa.Column("checksum", sa.String(length=64), server_default="", nullable=False),
        sa.Column("replication", sa.String(length=16), server_default="low", nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )

    old_rows = bind.execute(
        sa.text(
            "SELECT id, user_id, name, folder, folder_id, size, checksum, replication, created_at "
            "FROM file_items ORDER BY id"
        )
    ).fetchall()
    mapping: dict[int, str] = {row.id: str(uuid.uuid4()) for row in old_rows}
    file_items_2 = sa.table(
        "file_items_2",
        sa.column("id", NEW_ID),
        sa.column("user_id", sa.Integer()),
        sa.column("name", sa.String(4096)),
        sa.column("folder", sa.String(1024)),
        sa.column("folder_id", NEW_ID),
        sa.column("size", sa.Integer()),
        sa.column("checksum", sa.String(64)),
        sa.column("replication", sa.String(16)),
        sa.column("created_at", sa.DateTime(timezone=True)),
    )
    insert = file_items_2.insert()
    for row in old_rows:
        bind.execute(
            insert.values(
                id=mapping[row.id],
                user_id=row.user_id,
                name=row.name,
                folder=row.folder,
                folder_id=row.folder_id,
                size=row.size,
                checksum=row.checksum,
                replication=row.replication,
                created_at=row.created_at,
            )
        )
    # Индексы на архивной таблице не нужны — она заменит file_items ниже.

    # 2) Снять FK/индексы, ссылающиеся на старый file_items.id (обязательно
    # ДО смены типа колонки — PostgreSQL не даёт изменить тип колонки, пока
    # на неё активно внешнее ограничение).
    op.drop_index("ix_file_nodes_file_item_id", table_name="file_nodes")
    op.drop_constraint("file_nodes_file_item_id_fkey", "file_nodes", type_="foreignkey")
    op.drop_index("ix_public_links_file_id", table_name="public_links")
    op.drop_constraint("public_links_file_id_fkey", "public_links", type_="foreignkey")
    op.drop_constraint("upload_tasks_file_item_id_fkey", "upload_tasks", type_="foreignkey")

    # 3). Сменить тип зависимых колонок на varchar(36) ДО переноса значений,
    # чтобы в них можно было писать uuid-строки.
    op.alter_column("file_nodes", "file_item_id", type_=NEW_ID, existing_type=sa.Integer())
    op.alter_column("public_links", "file_id", type_=NEW_ID, existing_type=sa.Integer())
    op.alter_column("upload_tasks", "file_item_id", type_=NEW_ID, existing_type=sa.Integer())

    # 3) Перевести ссылки 3 таблиц (int -> uuid) через временную таблицу.
    if mapping:
        op.create_table(
            "_file_uid_map",
            sa.Column("old_id", sa.Integer(), primary_key=True),
            sa.Column("new_id", NEW_ID, nullable=False),
        )
        map_table = sa.table(
            "_file_uid_map",
            sa.column("old_id", sa.Integer()),
            sa.column("new_id", NEW_ID),
        )
        ins = map_table.insert()
        for old_id, new_id in mapping.items():
            bind.execute(ins.values(old_id=old_id, new_id=new_id))
        bind.execute(
            sa.text(
                "UPDATE file_nodes fn SET file_item_id = m.new_id "
                "FROM _file_uid_map m WHERE fn.file_item_id = m.old_id::text"
            )
        )
        bind.execute(
            sa.text(
                "UPDATE public_links pl SET file_id = m.new_id "
                "FROM _file_uid_map m WHERE pl.file_id = m.old_id::text"
            )
        )
        bind.execute(
            sa.text(
                "UPDATE upload_tasks ut SET file_item_id = m.new_id "
                "FROM _file_uid_map m WHERE ut.file_item_id = m.old_id::text"
            )
        )

    # 4) Заменить таблицу: старая больше не ссылается ни на что (FK сняты).
    op.drop_table("file_items")
    op.rename_table("file_items_2", "file_items")

    # 5) Индексы и user-связь.
    op.create_index("ix_file_items_user_id", "file_items", ["user_id"])
    op.create_index("ix_file_items_name", "file_items", ["name"])
    op.create_index("ix_file_items_folder", "file_items", ["folder"])
    op.create_index("ix_file_items_folder_id", "file_items", ["folder_id"])
    op.create_index("ix_file_items_replication", "file_items", ["replication"])
    op.create_foreign_key(
        "file_items_user_id_fkey", "file_items", "users", ["user_id"], ["id"], ondelete="CASCADE"
    )
    op.create_foreign_key(
        "fk_file_items_folder_id",
        "file_items",
        "folders",
        ["folder_id"],
        ["id"],
        ondelete="SET NULL",
    )

    # 6) Пересоздать FK зависимых таблиц на новый строковый id.
    op.create_index("ix_file_nodes_file_item_id", "file_nodes", ["file_item_id"])
    op.create_foreign_key(
        "file_nodes_file_item_id_fkey",
        "file_nodes",
        "file_items",
        ["file_item_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_index("ix_public_links_file_id", "public_links", ["file_id"])
    op.create_foreign_key(
        "public_links_file_id_fkey",
        "public_links",
        "file_items",
        ["file_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_foreign_key(
        "upload_tasks_file_item_id_fkey",
        "upload_tasks",
        "file_items",
        ["file_item_id"],
        ["id"],
        ondelete="SET NULL",
    )

    if mapping:
        op.drop_table("_file_uid_map")


def downgrade() -> None:
    """Откат: снова Integer id. Обратный перенос в Integer (по порядку строк)
    теряет исходные числовые значения — приёмлемо для dev-окружения."""
    raise NotImplementedError("Откат 0009 (возврат к int-id) не реализован.")
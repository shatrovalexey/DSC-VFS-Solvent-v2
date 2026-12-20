"""Правильные индексы под горячие запросы (file_nodes, file_items, upload_tasks).

Revision ID: 0012_query_indexes
Revises: 0011_account_availability
Create Date: 2026-12-20 00:00:00.000000

Составные индексы под реальные паттерны чтения (см. db.py / storage.manager.py):
  * file_nodes(file_item_id, position)  — части файла в порядке position
    (get_file_with_nodes, fetch). Одиночный ix_file_nodes_file_item_id покрывает
    только фильтр; порядок по position делает heap-sort.
  * file_nodes(account_id, file_item_id) — «все части аккаунта» (account_nodes,
    балансировка/перенос). Одиночный ix_file_nodes_account_id оставляет
    сортировку file_item_id в heap.
  * file_items(user_id, folder)          — GET /files?folder= (list_files),
    list_folders (DISTINCT folder) и резолвер resolve_path; покрывает и
    фильтр по user_id, и выборку по folder в одной структуре.
  * upload_tasks(user_id, status)        — count_active_upload_tasks
    (user_id + status IN pending/running) и списочные запросы задач
    пользователя. Одиночные индексы user_id/status покрывают лишь часть.

Индексы на append-heavy журнал upload_logs (aggregation) и на boolean-колонки
с низкой селективностью (accounts.enabled/available) сознательно не добавляются:
они ускорили бы редкие агрегации/фоновый проход, но замедлили бы запись и не
дали бы выигрыша на маленьких выборках. Все индексы соответствуют объявлениям
в models.py (create_all свежей схемы даёт ту же структуру).
"""

from typing import Sequence, Union

from alembic import op

# revision identifiers, used by Alembic.
revision: str = "0012_query_indexes"
down_revision: Union[str, Sequence[str], None] = "0011_account_availability"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_index(
        "ix_file_nodes_file_item_id_position",
        "file_nodes",
        ["file_item_id", "position"],
        unique=False,
    )
    op.create_index(
        "ix_file_nodes_account_id_file_item_id",
        "file_nodes",
        ["account_id", "file_item_id"],
        unique=False,
    )
    op.create_index(
        "ix_file_items_user_id_folder",
        "file_items",
        ["user_id", "folder"],
        unique=False,
    )
    op.create_index(
        "ix_upload_tasks_user_id_status",
        "upload_tasks",
        ["user_id", "status"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_upload_tasks_user_id_status", table_name="upload_tasks")
    op.drop_index("ix_file_items_user_id_folder", table_name="file_items")
    op.drop_index("ix_file_nodes_account_id_file_item_id", table_name="file_nodes")
    op.drop_index("ix_file_nodes_file_item_id_position", table_name="file_nodes")
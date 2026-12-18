# 07 · Схема БД и миграции (Alembic)

*← [Содержание](index.md)*

Схема базы управляется **Alembic**, поэтому её можно эволюционировать в
производстве без ручных `ALTER`.

* **Конфигурация**: `alembic.ini` (каталог миграций `migrations/`).
* **`migrations/env.py`**:
  * подключается к моделям проекта (`dsc_vfs_solvent.models.Base.metadata`);
  * берёт URL базы из `AppSettings.database_url()`;
  * учитывает src-layout.

## Миграции

* **Начальная миграция** `migrations/versions/0001_initial.py` создаёт таблицы:
  `users`, `auth_tokens`, `verification_codes`, `accounts`, `file_items`
  (с колонкой `replication`), `file_nodes` — с индексами и внешними ключами.
* **Миграция `0002_upload_tasks.py`** добавляет таблицу фоновых задач загрузки
  (`upload_tasks`) со статусами pending/running/done/failed.
* Полный перечень миграций (включая папки, публичные ссылки, журнал скачиваний
  и переход на UUID) — см. в [Истории версий](13-changelog.md).

## Применение миграций

Применение к живой базе:

```bash
.venv/bin/alembic upgrade head
```

Офлайн-проверка (генерация SQL без подключения к PostgreSQL):

```bash
.venv/bin/alembic upgrade head --sql
```

Новое изменение схемы оформляется как новая ревизия Alembic, а не как правка
`models.py` + ручной `ALTER`.

---

**← Назад:** [06 · Требования и установка](06-install.md)
**Далее:** [08 · REST API сервер](08-rest-api.md)
# 12 · Тестирование

*← [Содержание](index.md)*

Автотесты находятся в `tests/` (pytest + httpx TestClient + ruff для линта).
Покрывают драйверы внешних хранилищ и остальную инфраструктуру приложения.

Проверяется **работа всех драйверов хранилищ** в двух режимах:

| Режим | Описание | Файлы |
| --- | --- | --- |
| **с mock** (без сети) | драйверы тестируются на подставных соединениях/HTTP-ответах, без реальных хранилищ | `test_storage_drivers.py`, `test_storage_infra.py` |
| **без mock** (live) | реальная передача store → fetch → purge против подключённых серверов | `test_storage_live.py` |

## Быстрый запуск

```bash
make test            # полный mock-набор (без реальных серверов)
make test-drivers    # только драйверы + инфраструктура хранилища (mock)
make test-live       # реальные серверы: FTP/FTPS/SFTP/WebDAV/IMAP/S3/VK/SMB (без mock)
make test-all        # всё вместе: mock + live
make lint            # ruff-проверка src/ и tests/
```

Вручную (без Makefile):

```bash
.venv/bin/python -m pytest -q                     # mock-набор (e2e по умолчанию исключены)
.venv/bin/python -m pytest -q -m e2e              # live-набор (реальные серверы)
.venv/bin/python -m pytest tests/test_auth.py -v  # один файл
```

## Mock-тесты драйверов и инфраструктуры

**`tests/test_storage_drivers.py`** — каждый драйвер, операций store/fetch/purge
и обработка ошибок, на моках (без реальных подключений и без внешней сети):

| Драйвер | Что проверяется |
| --- | --- |
| FTP / FTPS | STOU (имя из первичного ответа 150), fetch, purge, ошибка соединения |
| SFTP | store/fetch/purge, ошибка сохранения |
| IMAP | store (hex-дамп в письме), fetch, purge, ошибка статуса |
| WebDAV | store (PUT+uuid), fetch, purge (404 — не ошибка), HTTP-ошибка |
| S3 | store (sha256), fetch, purge (404 — не ошибка), HTTP-ошибка |
| SMB | store/fetch/purge, ошибка «нет share» |
| VK | store (upload→docs.save), fetch, purge, нет токена, upload без file |

**`tests/test_storage_infra.py`** — инфраструктура хранилища (не драйверы):

- **фабрика** `build_driver`: реестр всех 8 типов драйверов, откат на IMAP
  для неизвестного типа, передача пароля/таймаутов, приоритет явного таймаута
  аккаунта;
- **кэш** `DriverCache`: переиспользование одного экземпляра, изоляция по
  аккаунтам, эвикция по TTL, `close()` закрывает все, `drop()` удаляет и
  пересоздаёт.

## Live-тесты (без mock)

**`tests/test_storage_live.py`** — помечены маркером `e2e`; выполняют реальную
передачу store → fetch → purge против подключённых серверов
(FTP/FTPS/SFTP/WebDAV/IMAP/S3/VK/SMB). Данные — случайные байты, после fetch сверяются
по SHA-256, после purge подтверждается отсутствие части на сервере.

Live-тесты **не входят** в обычный `pytest` (маркер `e2e` исключён через
`addopts` в `pyproject.toml`), чтобы не требовать живых серверов для полного
прогона. Запуск только через `-m e2e` / `make test-live`.

### Учётные данные live-серверов

Параметры подключения берутся из **`tests/credentials.json`** — файл в
`.gitignore`, в репозиторий **не** коммитится (там реальные пароли). Шаблон с
плейсхолдерами — **`tests/credentials.example.json`** (коммитится). Пример
структуры:

```json
{
  "ftp":   { "host": "127.0.0.1", "port": 21,  "login": "USER", "password": "PASS", "path": "_vfs" },
  "sftp":  { "host": "127.0.0.1", "port": 22,  "login": "USER", "password": "PASS", "path": "_vfs" },
  "imap":  { "host": "imap.example.org", "port": 993, "login": "USER@EXAMPLE", "password": "PASS", "path": "_vfs" },
  "webdav":{ "host": "webdav.example.org", "port": 443, "login": "USER@EXAMPLE", "password": "PASS", "path": "_vfs" },
  "s3":    { "host": "storage.example.com", "port": 443, "login": "ACCESS_KEY_ID", "password": "SECRET_KEY", "path": "bucket" }
}
```

Если файла нет или записи для конкретного драйвера нет — тест **пропускается**
(`skip`), остальные выполняются. Это позволяет запускать live-набор только с
теми серверами, что доступны.

## Требования к окружению

Для обычного набора нужна локальная PostgreSQL (задаётся через
`config/settings.json` или переменные `DB_*`). Структура таблиц создаётся
автоматически (`Database.create_all`); между тестами таблицы очищаются. Тесты,
требующие внешние хранилища, в mock-режиме подменяют `StorageManager` фиктивным
и не требуют реальной связи.

Live-набор требует доступности реальных серверов и валидных учёток в
`tests/credentials.json` (см. [Подключение хранилищ](15-storage-credentials.md)).

---

**← Назад:** [11 · Лицензия](11-license.md)
**Далее:** [13 · История версий](13-changelog.md)
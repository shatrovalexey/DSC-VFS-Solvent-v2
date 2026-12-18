# 06 · Требования и установка

*← [Содержание](index.md)*

## Требования

* Python >= 3.11
* PostgreSQL (схема управляется миграциями Alembic, см. [Схему БД](07-database.md))
* Доступ к FTP/FTPS-серверу, SFTP-серверу, IMAP-почтовому ящику, WebDAV-серверу,
  S3-совместимому объектному хранилищу, SMB-шаре (Windows) и/или аккаунту VK
  (экспериментально)
* Для SFTP дополнительно устанавливается библиотека `paramiko`; для SMB —
  библиотека `smbprotocol` (обе автоматически)

## Установка

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e .
.venv/bin/alembic upgrade head # применить миграции схемы (см. Схему БД)
```

## Быстрый старт одной командой

Проект собирается и запускается одной командой (Python + npm-зависимости
устанавливаются и веб-интерфейс собирается автоматически):

```bash
python run.py
```

После запуска откройте <https://127.0.0.1:8000/>.

## Запуск через Docker (с PostgreSQL)

В репозитории есть `Dockerfile` и `docker-compose.yml`: приложение и
PostgreSQL поднимаются одной командой, веб-интерфейс собирается внутри
образа.

```bash
# Собрать и запустить (фоном):
docker compose up -d --build

# Просмотр логов:
docker compose logs -f app
```

После запуска откройте <https://127.0.0.1:8000/>.

## Конфигурация Docker через переменные окружения

Можно указать в `.env` рядом с `docker-compose.yml`:

| Переменная | По умолчанию | Описание |
| --- | --- | --- |
| `POSTGRES_USER` | `dsc` | Пользователь PostgreSQL |
| `POSTGRES_PASSWORD` | `dsc` | Пароль PostgreSQL |
| `POSTGRES_DB` | `dsc_vfs_solvent` | Имя базы данных |
| `APP_PORT` | `8000` | Порт, публикуемый наружу |
| `DB_HOST` / `DB_PORT` | `db` / `5432` | Хост/порт БД (для app) |
| `SMTP_HOST` / `SMTP_PORT` | пусто / `587` | SMTP для писем (если пусто — лог-режим) |
| `SMTP_USER` / `SMTP_PASSWORD` | пусто | Учётные данные SMTP |
| `SMTP_FROM` | `noreply@ashatrov.ru` | Отправитель писем |
| `UPLOAD_WORKERS` | `4` | Макс. число параллельных фоновых загрузок файлов |
| `RATE_LIMIT_MAX` | `20` | Макс. запросов к auth-эндпоинтам за окно |
| `RATE_LIMIT_WINDOW` | `60` | Окно ограничения частоты запросов, сек |
| `TOKEN_TTL_SECONDS` | `2592000` | Срок действия токена доступа, сек (30 суток) |
| `CODE_TTL_SECONDS` | `1800` | Срок действия кода подтверждения e-mail, сек (30 минут) |

Данные PostgreSQL хранятся в volume `pgdata`, конфиг и RSA-ключи —
в volume `appdata` (`/app/config`). Остановка с удалением контейнеров:
`docker compose down` (volumes при этом сохраняются; чтобы удалить и их —
`docker compose down -v`).

---

**← Назад:** [05 · Многопользовательность и авторизация](05-multiuser-auth.md)
**Далее:** [07 · Схема БД и миграции](07-database.md)
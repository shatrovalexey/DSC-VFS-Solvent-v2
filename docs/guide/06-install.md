# 06 · Требования и установка

*← [Содержание](index.md)*

## Требования

* Python >= 3.11
* PostgreSQL (схема управляется миграциями Alembic, см. [Схему БД](07-database.md))
* Доступ к FTP/FTPS-серверу, SFTP-серверу, IMAP-почтовому ящику, WebDAV-серверу,
  S3-совместимому объектному хранилищу, SMB-шаре (Windows) и/или аккаунту VK
  (экспериментально; о получении токена см. [VK: получение access_token](14-vk-access-token.md))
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

## Запуск через Docker (PostgreSQL + приложение + nginx)

В репозитории есть `Dockerfile` и `docker-compose.yml`: три сервиса
(PostgreSQL, приложение и nginx) поднимаются одной командой. Веб-интерфейс
собирается внутри образа. Порт наружу публикует только **nginx** (HTTPS/443)
по схеме «nginx спереди» — он же обслуживает вход по клиентскому сертификату
(mTLS) и/или по логину-паролю, проксируя запросы на приложение.

```bash
# Собрать и запустить (фоном):
docker compose up -d --build

# Просмотр логов:
docker compose logs -f app        # приложение
docker compose logs -f nginx      # nginx
```

После запуска откройте <https://127.0.0.1:443> (наружу смотрит nginx).

При старте контейнера `app` автоматически выполняются миграции схемы БД
(`alembic upgrade head`) — отдельно запускать их не нужно. Для всех сервисов
(`db`, `app`, `nginx`) настроены healthcheck'и, поэтому контейнеры стартуют
в правильном порядке (`depends_on: condition: service_healthy`).

Резервное копирование — скриптом [`docker/backup.sh`](../../docker/backup.sh):
снимает дамп PostgreSQL и архив данных приложения (`appdata`). Запуск:
`./docker/backup.sh` (каталог `backups/`, переменные `BACKUP_DIR`, `BACKUP_KEEP`).
Для регулярного запуска подключите его к cron/systemd-timer.

## Конфигурация Docker через переменные окружения

Можно указать в `.env` рядом с `docker-compose.yml`:

| Переменная | По умолчанию | Описание |
| --- | --- | --- |
| `POSTGRES_USER` | `dsc` | Пользователь PostgreSQL |
| `POSTGRES_PASSWORD` | `dsc` | Пароль PostgreSQL |
| `POSTGRES_DB` | `dsc_vfs_solvent` | Имя базы данных |
| `NGINX_HTTPS_PORT` | `443` | Внешний HTTPS-порт nginx, публикуемый наружу |
| `APP_PORT` | `8000` | Внутренний порт приложения (не публикуется наружу) |
| `DB_HOST` / `DB_PORT` | `db` / `5432` | Хост/порт БД (для app) |
| `SMTP_HOST` / `SMTP_PORT` | пусто / `587` | SMTP для писем (если пусто — лог-режим) |
| `SMTP_USER` / `SMTP_PASSWORD` | пусто | Учётные данные SMTP |
| `SMTP_FROM` | `noreply@ashatrov.ru` | Отправитель писем |
| `APP_ENV` | `prod` | Режим окружения (`dev`/`prod`). В `prod` вход требует 2FA через e-mail (нужен SMTP); в `dev` 2FA отключена |
| `UPLOAD_WORKERS` | `4` | Макс. число параллельных фоновых загрузок файлов |
| `RATE_LIMIT_MAX` | `20` | Макс. запросов к auth-эндпоинтам за окно |
| `RATE_LIMIT_WINDOW` | `60` | Окно ограничения частоты запросов, сек |
| `TOKEN_TTL_SECONDS` | `2592000` | Срок действия токена доступа, сек (30 суток) |
| `CODE_TTL_SECONDS` | `1800` | Срок действия кода подтверждения e-mail, сек (30 минут) |

Данные PostgreSQL хранятся в volume `pgdata`, а всё состояние приложения —
`config/` (RSA/master-ключи) и `data/tls/` (HTTPS- и mTLS-сертификаты) —
в volume `appdata` (`/app`). Остановка с удалением контейнеров:
`docker compose down` (volumes при этом сохраняются; чтобы удалить и их —
`docker compose down -v`).

---

**← Назад:** [05 · Многопользовательность и авторизация](05-multiuser-auth.md)
**Далее:** [07 · Схема БД и миграции](07-database.md)
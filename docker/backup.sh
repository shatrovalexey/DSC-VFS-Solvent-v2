#!/bin/sh
# ==========================================================================
# Резервное копирование dsc-vfs-solvent (Docker).
#
# Снимает:
#   * дамп PostgreSQL (pg_dump, сжатый gzip) из контейнера `db`;
#   * архив volume `appdata` (/app в контейнере `app`) — config + data/tls.
#
# Запуск:
#   ./docker/backup.sh                    # в корень <PROJECT>/backups
#   BACKUP_DIR=/path/to/dir ./docker/backup.sh
#
# Для автоматизации можно вызывать по cron/systemd-timer (см. README/docs).
# ==========================================================================
set -eu

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$PROJECT_DIR"

BACKUP_DIR="${BACKUP_DIR:-$PWD/backups}"
mkdir -p "$BACKUP_DIR"

STAMP="$(date +%Y%m%d-%H%M%S)"
db_file="$BACKUP_DIR/dsc-vfs-solvent-db-$STAMP.sql.gz"
appdata_file="$BACKUP_DIR/dsc-vfs-solvent-appdata-$STAMP.tar.gz"

# Имена БД/пользователя из окружения (как в docker-compose `.env`).
POSTGRES_USER="${POSTGRES_USER:-dsc}"
POSTGRES_DB="${POSTGRES_DB:-dsc_vfs_solvent}"

echo "Резервное копирование в $BACKUP_DIR"

# 1) Дамп PostgreSQL.
echo "  > БД ($POSTGRES_DB) -> $db_file"
docker compose exec -T db pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB" | gzip > "$db_file"

# 2) Volume appdata (config + data/tls) из контейнера app.
echo "  > appdata -> $appdata_file"
docker compose exec -T app tar czf - -C /app . > "$appdata_file"

echo "Готово:"
echo "  $db_file"
echo "  $appdata_file"

# Храним последние N дампов (остальные удаляем).
KEEP="${BACKUP_KEEP:-7}"
echo "Удаляю старые архивы (оставляю последние $KEEP)..."
ls -1t "$BACKUP_DIR"/dsc-vfs-solvent-db-*.sql.gz 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f --
ls -1t "$BACKUP_DIR"/dsc-vfs-solvent-appdata-*.tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f --
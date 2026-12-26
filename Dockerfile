# syntax=docker/dockerfile:1

# ==========================================================================
# dsc-vfs-solvent: многоступенчатая сборка Docker-образа.
#
#   Стадия web-build — сборка веб-интерфейса (Node.js + Gulp/esbuild).
#   Стадия runtime   — Python-приложение + собранные статические файлы.
# ==========================================================================

# --- Сборка веб-интерфейса ------------------------------------------------
FROM node:20-alpine AS web-build

WORKDIR /web

# Сначала копируем манифесты, чтобы слой npm install кэшировался.
COPY package.json tsconfig.json gulpfile.js ./
COPY src/dsc_vfs_solvent/web ./src/dsc_vfs_solvent/web

RUN npm install --no-audit --no-fund && npm run build

# --- Runtime (Python-приложение) -----------------------------------------
FROM python:3.11-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

LABEL org.opencontainers.image.title="dsc-vfs-solvent" \
      org.opencontainers.image.description="Децентрализованное невидимое хранилище" \
      org.opencontainers.image.licenses="Freeware — see https://github.com/shatrovalexey/DSC-VFS-Web/blob/main/LICENSE.pdf"

WORKDIR /app

# Копируем исходники пакета и собранный веб-интерфейс ДО установки,
# чтобы setuptools включил web/dist в устанавливаемый пакет.
COPY pyproject.toml README.md LICENSE LICENSE.pdf ./
COPY src ./src
COPY --from=web-build /web/src/dsc_vfs_solvent/web/dist ./src/dsc_vfs_solvent/web/dist

# Alembic-миграции (нужны для alembic upgrade head при старте).
COPY alembic.ini migrations ./

# dsc-vfs-core — приватный репозиторий: pip тянет его как git+https://...
# Клонируем по SSH через BuildKit ssh-agent (ключ в образ не попадает).
# Сборка: docker build --ssh default="$SSH_AUTH_SOCK" -t dsc-vfs-solvent:scan .
# После установки git/openssh-client удаляем, чтобы не тащить лишнее в образ.
RUN --mount=type=ssh \
    apt-get update \
    && apt-get install -y --no-install-recommends git openssh-client \
    && git config --global url."ssh://git@github.com/".insteadOf "https://github.com/" \
    && GIT_SSH_COMMAND='ssh -o StrictHostKeyChecking=accept-new' \
       pip install --no-cache-dir . \
    && apt-get purge -y --auto-remove git openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY run.py ./
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 8000

CMD ["/entrypoint.sh"]
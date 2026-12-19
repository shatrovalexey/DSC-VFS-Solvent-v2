"""Конфигурация приложения.

Настройки загружаются из файла settings (JSON), переменных окружения.
RSA-пара сервера генерируется автоматически при первом запуске и
используется для передачи ключей пользователей (RSA-OAEP).
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import quote_plus

from pydantic import BaseModel, Field

from dsc_vfs_solvent import crypto


# Единый источник срока действия токена доступа по умолчанию (секунды).
# Значение поля AppSettings.token_ttl_seconds и все места, где нужен токен,
# зависят от этой константы — не дублируй число в других модулях.
DEFAULT_TOKEN_TTL_SECONDS = 30 * 24 * 3600


class AppSettings(BaseModel):
    """Основные настройки приложения."""

    # Подключение к PostgreSQL (DSN собирается из этих полей).
    db_host: str = "127.0.0.1"
    db_port: int = 5432
    db_user: str = "postgres"
    db_password: str = ""
    db_name: str = "dsc_vfs_solvent"
    data_dir: Path = Path("data")
    chunk_size: int = Field(default=1024 * 1024, ge=64 * 1024)
    # Максимальное число одновременно обрабатываемых фоновых загрузок файлов.
    # Ограничивает число потоков воркеров и пиковое потребление соединений
    # к хранилищам и БД при параллельных upload-задачах.
    upload_workers: int = Field(default=4, ge=1, le=64)
    # Максимальное число одновременно активных загрузок на одного пользователя
    # (задач в статусе pending/running). Защита от неограниченного запуска
    # фоновых задач одним пользователем.
    max_active_uploads_per_user: int = Field(default=5, ge=1, le=1000)
    # Максимальное число одновременно выполняющих «тяжёлых» файловых операций
    # на одного пользователя (replicate/dereplicate/migrate). Защита пула
    # соединений хранилищ и БД от перегрузки тяжёлыми операциями.
    max_active_ops_per_user: int = Field(default=4, ge=1, le=1000)
    # Таймауты хранилищ по умолчанию для каждого типа драйвера (секунды).
    # Ключ — тип драйвера (ftp/ftps/sftp/imap/webdav/s3/vk/smb). Для каждого
    # типа два таймаута: `connect` — установление соединения, `op` — одна
    # операция (store/fetch/purge). Эти значения берутся, если у аккаунта не
    # задан собственный таймаут (timeout_connect/timeout_op).
    storage_timeouts: dict[str, dict[str, int]] = Field(
        default_factory=lambda: {
            "ftp": {"connect": 30, "op": 60},
            "ftps": {"connect": 30, "op": 60},
            "sftp": {"connect": 30, "op": 60},
            "imap": {"connect": 60, "op": 30},
            "webdav": {"connect": 300, "op": 180},
            "s3": {"connect": 30, "op": 60},
            "vk": {"connect": 60, "op": 120},
            "smb": {"connect": 30, "op": 60},
        }
    )
    # Параметры повторов операций с хранилищами (store/fetch/purge) при
    # временных сбоях внешних сервисов (например, нестабильный upload у VK).
    # `attempts` — число повторов операции после первой попытки, `delay` —
    # пауза (секунды) между попытками (между попытками соединение
    # переподключается). Значения применяются ко всем драйверам.
    storage_retries: dict[str, int | float] = Field(
        default_factory=lambda: {"attempts": 3, "delay": 1.0}
    )
    # Ограничение частоты запросов к эндпоинтам аутентификации:
    # максимум rate_limit_max событий (по IP или e-mail) за rate_limit_window
    # секунд — защита от brute-force и перебора кодов.
    rate_limit_max: int = Field(default=20, ge=1, le=10_000)
    rate_limit_window: int = Field(default=60, ge=1, le=86_400)
    # Срок действия токена доступа (секунды). По умолчанию 30 суток
    # (см. DEFAULT_TOKEN_TTL_SECONDS — единый источник).
    token_ttl_seconds: int = Field(default=DEFAULT_TOKEN_TTL_SECONDS, ge=60, le=365 * 24 * 3600)
    # Срок действия одноразового кода подтверждения e-mail / сброса пароля
    # (секунды). По умолчанию 30 минут.
    code_ttl_seconds: int = Field(default=30 * 60, ge=60, le=24 * 3600)
    # Проверять соединение с хранилищем (prepare) при сохранении учётной
    # записи (POST/PATCH /api/accounts). Рекомендуется: отсекает неверные
    # данные до создания записи.
    verify_account_on_save: bool = Field(default=True)
    # HTTP(S)-адрес сервиса «Ворота» (proxy gateway), который подбирает
    # прокси для доступа к недоступным напрямую хостам хранилищ. Пусто —
    # интеграция с прокси выключена (всё работает как раньше). См. модуль
    # `storage/proxy_transport.py`.
    proxy_gateway_url: str = ""
    # Адрес HTTP(S)-прокси (nginx-слой proxy-проекта) для доступа к HTTP-хранилищам
    # (VK/WebDAV/S3), например "http://127.0.0.1:8080". Задаётся напрямую настройкой;
    # если пусто — адрес пробуется получить у SDK «Ворот» (если SDK это умеет).
    # Пусто и недоступно → прямое подключение без прокси.
    proxy_nginx_url: str = ""
    # Тип шлюза, запрашиваемый у «Ворот» через SDK get_gateway(type=...):
    # "socks5" — единый SOCKS5-шлюз (по умолчанию), "mutex" — мультиплекс-шлюз
    # (HTTP/HTTPS-хранилища). Пустой gateway_url → интеграция выключена.
    proxy_mode: str = "socks5"
    # Число прокси, запрашиваемых у «Ворот» на один целевой хост:порт.
    proxy_pool_size: int = Field(default=5, ge=1, le=100)
    # Максимальное число одновременно открытых соединений через прокси по всем
    # пользователям. Жёсткий потолок, чтобы тысячи пользователей не открыли
    # неограниченное число туннелей к прокси и не исчерпали дескрипторы.
    proxy_max_connections: int = Field(default=200, ge=1, le=100_000)
    # Срок жизни кэшированного прокси-соединения (секунды). Короткий TTL, т.к.
    # прокси протухают быстрее прямых хостов; короткий TTL не копит туннели.
    proxy_connect_ttl: int = Field(default=60, ge=1, le=3600)
    # Имена/IP, которые НЕ проксировать через шлюз (например, адрес БД или
    # внутренние сервисы). Через запятую. Помимо них всегда не проксируются
    # приватные/loopback-адреса и сам адрес шлюза.
    proxy_bypass: str = ""
    # Запускать изолированный worker-процесс для операций с частями файлов
    # (store/fetch/purge одной части). Внутри worker безопасно применять прокси
    # (nginx/SDK/перехват сокетов), не затрагивая основной процесс (БД/HTTP/SMTP).
    # Выключено = все операции выполняются в основном процессе (фолбэк).
    worker_enabled: bool = False
    # Поведение при недоступности/ошибке worker (если worker_enabled):
    # "auto"  — операции автоматически выполняются inline в основном процессе
    #           (worker — опциональная оптимизация, пользователь не страдает);
    # "strict"— если worker включён, но не отвечает/падает — операция завершается
    #           явной ошибкой, инiline-фолбэк не используется.
    worker_fallback: str = "auto"
    # Запускать изолированный key-ring-процесс: хранитель user_key и RSA-ключей.
    # Он сам RSA-расшифровывает user_key из X-VFS-Key и расшифровывает пароли
    # аккаунтов; расшифрованный user_key не покидает key-ring. Пусто/False —
    # ключи обрабатываются в основном процессе (KeyRingStore как раньше).
    keyring_enabled: bool = False
    api_host: str = "127.0.0.1"
    api_port: int = 8000
    # Имена/IP, добавляемые в Subject Alternative Name сертификата (SAN).
    # Сервер всегда работает по HTTPS с самоподписанным сертификатом
    # (data/tls), сгенерированным при первом запуске. Сертификат можно скачать
    # в веб-интерфейсе. По умолчанию берётся api_host (+ localhost).
    tls_hosts: list[str] = Field(default_factory=list)
    # SMTP для отправки писем (код подтверждения e-mail, восстановление пароля).
    # Если smtp_host пустой — письма пишутся в лог (режим разработки).
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from: str = "noreply@ashatrov.ru"
    # RSA-пара сервера для передачи ключей пользователей (генерируется сама).
    rsa_private_pem: str = ""
    rsa_public_pem: str = ""
    # Серверный master-ключ для шифрования ключей частей файлов
    # (FileNode.password). Генерируется при первом запуске; хранится только
    # в конфигурации сервера, в БД не попадает.
    master_key: str = ""
    log_level: str = "INFO"
    # Режим окружения: "prod" (по умолчанию) или "dev".
    # В dev 2FA-вход отключён (код не требуется); в prod — обязателен через SMTP.
    app_env: str = "prod"
    # Файл лога с ротацией (пусто — писать только в stdout).
    # По умолчанию логи пишутся и в stdout, и в этот файл (data/logs).
    log_file: Path = Path("data/logs/dsc_vfs_solvent.log")
    # Максимальный размер одного файла лога до ротации (байт) и число
    # хранимых ротационных файлов (backupCount).
    log_max_bytes: int = Field(default=5 * 1024 * 1024, ge=64 * 1024)
    log_backup_count: int = Field(default=5, ge=1, le=100)
    config_file: Path = Path("config/settings.json")

    def database_url(self) -> str:
        """Собрать SQLAlchemy DSN для PostgreSQL из отдельных полей."""
        return (
            f"postgresql+psycopg://{quote_plus(self.db_user)}:"
            f"{quote_plus(self.db_password)}@{self.db_host}:{self.db_port}/{self.db_name}"
        )

    # Пути к файлам TLS-сертификата и ключа (в каталоге данных).
    @property
    def tls_cert_path(self) -> Path:
        return Path(self.data_dir) / "tls" / "cert.pem"

    @property
    def tls_key_path(self) -> Path:
        return Path(self.data_dir) / "tls" / "key.pem"

    def tls_san_hosts(self) -> list[str]:
        """Хосты для сертификата: явные tls_hosts, иначе — api_host (+ localhost)."""
        if self.tls_hosts:
            return self.tls_hosts
        hosts = [self.api_host]
        if self.api_host not in ("localhost", "127.0.0.1", "::1"):
            hosts.append("localhost")
        return hosts

    @property
    def is_dev(self) -> bool:
        """Режим разработки (APP_ENV=dev)."""
        return self.app_env.strip().lower() == "dev"

    def ensure_dirs(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)

    def ensure_rsa_keys(self) -> None:
        """Сгенерировать RSA-пару сервера, если её ещё нет."""
        if self.rsa_private_pem and self.rsa_public_pem:
            return
        private_pem, public_pem = crypto.generate_rsa_keypair()
        self.rsa_private_pem = private_pem
        self.rsa_public_pem = public_pem
        self.save()

    def ensure_master_key(self) -> str:
        """Сгенерировать серверный master-ключ, если его ещё нет.

        Возвращает master-ключ (для шифрования/расшифровки ключей частей).
        """
        if not self.master_key:
            self.master_key = crypto.generate_master_key()
            self.save()
        return self.master_key

    def ensure_tls_certificate(self) -> None:
        """Сгенерировать (при отсутствии) самоподписанный TLS-сертификат.

        Сервер всегда работает по HTTPS, поэтому сертификат обязателен.
        Генерируется в каталоге данных и может быть скачан в веб-интерфейсе.
        Также гарантируется наличие CA для выпуска клиентских сертификатов (mTLS).
        """
        from dsc_vfs_solvent import mtls, tls

        tls.ensure_certificate(self.data_dir, self.tls_san_hosts(), overwrite=False)
        # CA для клиентских сертификатов mTLS (нужен и для nginx-проверки).
        mtls.MTLSStore(self.data_dir).ensure_ca()

    @classmethod
    def load(cls, path: Path | None = None) -> "AppSettings":
        """Загрузить настройки.

        Приоритет: файл конфигурации (config/settings.json или DSC_VFS_CONFIG),
        затем переменные окружения (DB_*, API_*, SMTP_*, LOG_LEVEL), затем
        значения по умолчанию. Переменные окружения удобны для запуска
        в Docker.
        """
        config_file = path or cls._env_path()
        raw: dict = {}
        if config_file.exists():
            raw = json.loads(config_file.read_text(encoding="utf-8"))
            raw = {k: v for k, v in raw.items() if v is not None}
        return cls.model_validate({**raw, **cls._env_values()})

    @staticmethod
    def _env_values() -> dict:
        """Значения настроек из переменных окружения (только заданные)."""
        env_map = {
            "DB_HOST": "db_host",
            "DB_PORT": "db_port",
            "DB_USER": "db_user",
            "DB_PASSWORD": "db_password",
            "DB_NAME": "db_name",
            "API_HOST": "api_host",
            "API_PORT": "api_port",
            "SMTP_HOST": "smtp_host",
            "SMTP_PORT": "smtp_port",
            "SMTP_USER": "smtp_user",
            "SMTP_PASSWORD": "smtp_password",
            "SMTP_FROM": "smtp_from",
            "LOG_LEVEL": "log_level",
            "APP_ENV": "app_env",
            "LOG_FILE": "log_file",
            "LOG_MAX_BYTES": "log_max_bytes",
            "LOG_BACKUP_COUNT": "log_backup_count",
            "UPLOAD_WORKERS": "upload_workers",
            "MAX_ACTIVE_UPLOADS_PER_USER": "max_active_uploads_per_user",
            "MAX_ACTIVE_OPS_PER_USER": "max_active_ops_per_user",
            "RATE_LIMIT_MAX": "rate_limit_max",
            "RATE_LIMIT_WINDOW": "rate_limit_window",
            "TOKEN_TTL_SECONDS": "token_ttl_seconds",
            "CODE_TTL_SECONDS": "code_ttl_seconds",
            "VERIFY_ACCOUNT_ON_SAVE": "verify_account_on_save",
            "PROXY_GATEWAY_URL": "proxy_gateway_url",
            "PROXY_NGINX_URL": "proxy_nginx_url",
            "PROXY_MODE": "proxy_mode",
            "PROXY_POOL_SIZE": "proxy_pool_size",
            "PROXY_MAX_CONNECTIONS": "proxy_max_connections",
            "PROXY_CONNECT_TTL": "proxy_connect_ttl",
            "PROXY_BYPASS": "proxy_bypass",
            "WORKER_ENABLED": "worker_enabled",
            "WORKER_FALLBACK": "worker_fallback",
            "KEYRING_ENABLED": "keyring_enabled",
        }
        result: dict = {}
        for env_name, field in env_map.items():
            value = os.environ.get(env_name)
            if value is not None and value != "":
                result[field] = value
        return result

    @staticmethod
    def _env_path() -> Path:
        return Path(os.environ.get("DSC_VFS_CONFIG", "config/settings.json"))

    def save(self, path: Path | None = None) -> Path:
        target = path or self.config_file
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            self.model_dump_json(indent=2, exclude_none=True),
            encoding="utf-8",
        )
        return target
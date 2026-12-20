"""Общие фикстуры для автотестов API (pytest + httpx TestClient).

Используется локальная тестовая PostgreSQL-база (задаётся через
`config/settings.json`, переменные окружения `DB_*` или pytest опции).
Между тестами таблицы очищаются, чтобы тесты были изолированы.
"""

from __future__ import annotations

import base64
import uuid

import pytest
from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from fastapi.testclient import TestClient
from sqlalchemy import text

import dsc_vfs_solvent.auth as auth_mod
from dsc_vfs_solvent.api import deps
from dsc_vfs_solvent.api.main import app
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.models import Account, Base, FileItem, FileNode
from dsc_vfs_solvent.settings import AppSettings


@pytest.fixture(scope="session")
def settings() -> AppSettings:
    """Настройки приложения из config/settings.json (или env DB_*)."""
    return AppSettings.load()


@pytest.fixture(scope="session", autouse=True)
def db(settings: AppSettings) -> Database:
    """Подключение к тестовой базе (инициализирует структуру таблиц).

    Для детерминизма схема пересоздаётся с нуля (drop + create), чтобы она
    всегда соответствовала текущим моделям: `create_all` не изменяет уже
    существующие таблицы, поэтому добавленные колонки (например `available`)
    были бы иначе недоступны из устаревшей схемы. Тестовая БД — выделенная
    локальная (`db_name` из config), данные из неё не нужны между сессиями.
    """
    database = Database(settings.database_url())
    database.drop_all()
    database.create_all()
    return database


@pytest.fixture()
def client(settings: AppSettings):
    """HTTP-клиент приложения (лифтappный цикл выполняется)."""
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def email() -> str:
    """Уникальный e-mail на каждый тест (изоляция от остатков в БД)."""
    return f"user-{uuid.uuid4().hex[:12]}@example.com"


@pytest.fixture()
def capture_code(monkeypatch) -> dict[str, str]:
    """Перехватить отправку кодов и сохранить их по назначению (purpose).

    `captured["code"]` — последний отправленный код (для совместимости);
    `captured[purpose]` — код конкретного назначения (verify_email,
    login_2fa, reset_password и т.д.).
    """
    captured: dict[str, str] = {}

    def _capture(settings, to, code, purpose):
        captured["code"] = code
        captured[purpose] = code

    monkeypatch.setattr(auth_mod, "send_code", _capture)
    return captured


def _encrypt_user_key(public_key_pem: str, user_key: str) -> str:
    """Зашифровать user_key открытым RSA-ключом сервера (RSA-OAEP)."""
    pub = RSA.import_key(public_key_pem)
    cipher = PKCS1_OAEP.new(pub)
    return base64.b64encode(cipher.encrypt(user_key.encode("utf-8"))).decode("ascii")


@pytest.fixture()
def user(client, email, capture_code):
    """Зарегистрирован и подтверждён пользователь: {token, user_key}."""
    public = client.get("/api/auth/public-key").json()["public_key"]
    user_key = "k" + uuid.uuid4().hex * 2  # 65 hex-символов, произвольный ключ
    wrapped = _encrypt_user_key(public, user_key)

    resp = client.post(
        "/api/auth/register",
        json={"username": email, "password": "secret-pass-123"},
        headers={"X-VFS-Key": wrapped},
    )
    assert resp.status_code == 200, resp.text
    if not capture_code:
        raise AssertionError("код подтверждения не перехвачен")
    verify = client.post(
        "/api/auth/verify",
        json={"username": email, "code": capture_code["code"]},
    )
    assert verify.status_code == 200, verify.text
    me = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {verify.json()['token']}"},
    ).json()
    return {
        "token": verify.json()["token"],
        "user_key": user_key,
        "email": email,
        "user_id": me["id"],
    }


@pytest.fixture()
def verified_token(user) -> str:
    """Токен подтверждённого пользователя."""
    return user["token"]


@pytest.fixture()
def user_headers(client, user) -> dict:
    """Заголовки авторизации + X-VFS-Key (зашифрованный ключ пользователя).

    Нужен для операций, которые шифруют пароли аккаунтов ключом пользователя
    (создание/обновление аккаунтов).
    """
    public = client.get("/api/auth/public-key").json()["public_key"]
    wrapped = _encrypt_user_key(public, user["user_key"])
    return {
        "Authorization": f"Bearer {user['token']}",
        "X-VFS-Key": wrapped,
    }


class _FakeStorageManager:
    """Имитация StorageManager для маршрутов, требующих внешние хранилища.

    Реальных подключений не делает; методы возвращают фиксированные значения.
    """

    def __init__(self) -> None:
        self.purged: list[int] = []
        self.replicated: list[tuple[int, str]] = []
        self.stream = b"fake-file-content"

    def purge(self, file_id, user_id=None):
        self.purged.append(file_id)
        return True

    def replicate_file(self, file_id, user_id=None, level="high"):
        self.replicated.append((file_id, level))
        return 1

    def dereplicate_file(self, file_id, user_id=None, level="low"):
        return 1

    def migrate_account(self, account_id, user_id=None):
        return 0

    def destroy_account(self, account_id, user_id=None):
        return 0

    def fetch_parts_stream(self, file_id, user_id=None):
        yield self.stream


@pytest.fixture()
def stub_storage():
    """Подменить `get_storage_manager` фиктивным менеджером (без внешних связей)."""
    fake = _FakeStorageManager()
    from dsc_vfs_solvent.api import deps

    app.dependency_overrides[deps.get_storage_manager] = lambda: fake
    yield fake
    app.dependency_overrides.pop(deps.get_storage_manager, None)


@pytest.fixture()
def file_with_nodes(user):
    """Файл пользователя с одной частью (в БД), для тестов публичных ссылок.

    Возвращает file_id. Пароль аккаунта шифруется ключом пользователя,
    чтобы `_build_account_passwords_cipher` мог его расшифровать.
    """
    from dsc_vfs_solvent import crypto

    db = deps.app_state.db
    db_user_id = user["user_id"]
    with db.session() as s:
        account = Account(
            user_id=db_user_id,
            driver="ftp",
            host="storage.example.com",
            port=0,
            login="u",
            password_cipher=crypto.encrypt_account_password("p@ss", user["user_key"]),
            label="test",
            enabled=True,
        )
        s.add(account)
        s.flush()
        item = FileItem(
            user_id=db_user_id,
            name="report.bin",
            folder="",
            size=4,
            replication="low",
        )
        s.add(item)
        s.flush()
        s.add(FileNode(
            file_item_id=item.id,
            account_id=account.id,
            remote_id="remote-1",
            checksum="",
            password="",
            position=0,
        ))
        s.flush()
        return item.id


@pytest.fixture()
def clean_db(client):
    """После каждого теста очистить все таблицы (кроме alembic_version).

    Зависит от `client`: очистка выполняется, пока приложение живо
    (до выхода из TestClient).
    """
    yield
    tables = [
        t for t in Base.metadata.sorted_tables
        if t.name != "alembic_version"
    ]
    db = deps.app_state.db
    with db.engine.begin() as conn:
        # Отключаем FK на время очистки, затем удаляем строки.
        conn.execute(text("SET session_replication_role = replica"))
        for table in tables:
            conn.execute(table.delete())
        conn.execute(text("SET session_replication_role = DEFAULT"))
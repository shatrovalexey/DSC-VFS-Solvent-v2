"""Автотесты TLS-сертификата для WebDAV и маршрутов выдачи.

Сервер всегда работает по HTTPS с самоподписанным сертификатом, поэтому:
  * `/api/webdav/certificate/status` сообщает enabled=True и https-адрес;
  * `/api/webdav/certificate` отдаёт PEM-сертификат.

Маршруты не требуют авторизации, но используют настройки через `SettingsDep`.
Чтобы не зависеть от реального config/settings.json, в тестах настройки
подменяются временными (isolated settings) с генерацией сертификата в tmp_path.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from dsc_vfs_solvent.api.main import app
from dsc_vfs_solvent.settings import AppSettings
from dsc_vfs_solvent.tls import ensure_certificate, load_certificate_pem


@pytest.fixture()
def tls_settings(tmp_path):
    """Временные настройки с включённым HTTPS-каталогом и сгенерированным сертификатом."""
    settings = AppSettings(data_dir=tmp_path)
    settings.ensure_tls_certificate()
    return settings


@pytest.fixture()
def isolated_client(tls_settings):
    """TestClient с переопределённой зависимостью настроек на временные."""
    from dsc_vfs_solvent.api.deps import get_app_settings

    app.dependency_overrides[get_app_settings] = lambda: tls_settings
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.pop(get_app_settings, None)


def test_certificate_status_enabled(isolated_client):
    """Статус сообщает enabled=True и https-адрес WebDAV."""
    r = isolated_client.get("/api/webdav/certificate/status")
    assert r.status_code == 200
    data = r.json()
    assert data["enabled"] is True
    assert data["certificate_available"] is True
    assert data["dav_url"].startswith("https")
    assert data["dav_url"].endswith("/dav")


def test_download_certificate_returns_pem(isolated_client):
    """Скачивание возвращает PEM-сертификат (disposition attachment)."""
    r = isolated_client.get("/api/webdav/certificate")
    assert r.status_code == 200
    assert r.text.startswith("-----BEGIN CERTIFICATE-----")
    assert "attachment" in r.headers.get("content-disposition", "")


def test_ensure_certificate_generates_pem(tmp_path):
    """Генерация создаёт файлы сертификата и ключа; содержимое — PEM."""
    cert, key = ensure_certificate(tmp_path, ["127.0.0.1", "localhost", "example.com"])
    assert cert.exists()
    assert key.exists()
    assert (key.stat().st_mode & 0o777) == 0o600
    pem = load_certificate_pem(cert)
    assert pem is not None
    assert pem.startswith("-----BEGIN CERTIFICATE-----")


def test_ensure_certificate_idempotent(tmp_path):
    """Повторный вызов не пересоздаёт сертификат (тот же файл, mtime стабилен)."""
    cert1, _ = ensure_certificate(tmp_path, ["dav.example.com"])
    body1 = cert1.read_bytes()
    cert2, _ = ensure_certificate(tmp_path, ["dav.example.com"])
    assert cert1 == cert2
    assert body1 == cert2.read_bytes()


def test_load_certificate_none_when_missing(tmp_path):
    """Если файла нет — load_certificate_pem возвращает None."""
    missing = tmp_path / "nope" / "cert.pem"
    assert load_certificate_pem(missing) is None
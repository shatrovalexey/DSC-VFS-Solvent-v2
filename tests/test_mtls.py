"""Автотесты клиентских сертификатов (mTLS WebDAV).

Проверяют:
* генерацию CA и выпуск клиентского сертификата (MTLSStore);
* вычисление отпечатка PEM-сертификата;
* REST-маршруты выпуска/списка/отзыва клиентского сертификата;
* авторизацию WebDAV по клиентскому сертификату (без пароля).
"""

from __future__ import annotations

import base64
import datetime as dt
import io

import pytest

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.mtls import MTLSStore, fingerprint_of_pem
from dsc_vfs_solvent.tls import load_certificate_pem


def _basic(email: str, password: str = "secret-pass-123") -> str:
    raw = f"{email}:{password}"
    return "Basic " + base64.b64encode(raw.encode()).decode()


# -- Unit: MTLSStore -------------------------------------------------------


def test_mtls_ensure_and_issue(tmp_path):
    """Генерация CA и выпуск клиентского сертификата создают файлы и p12."""
    store = MTLSStore(tmp_path)
    cert, key = store.ensure_ca()
    assert cert.exists() and key.exists()
    ca_pem = store.ca_cert_pem()
    assert ca_pem.startswith("-----BEGIN CERTIFICATE-----")

    cert_path, p12_path, fingerprint = store.issue_client_cert(1, "a" * 64)
    assert cert_path.exists()
    assert p12_path.exists()
    assert p12_path.suffix == ".p12"
    assert len(fingerprint) == 64  # hex SHA-256


def test_fingerprint_of_pem(tmp_path):
    """Отпечаток вычисляется корректно и совпадает с выданным."""
    store = MTLSStore(tmp_path)
    cert_path, _p12, fp = store.issue_client_cert(7, "b" * 64)
    pem = cert_path.read_text(encoding="utf-8")
    assert fingerprint_of_pem(pem) == fp


def test_ca_cert_fingerprint_stable(tmp_path):
    """Fingerprint CA стабилен между вызовами."""
    store = MTLSStore(tmp_path)
    store.ensure_ca()
    fp1 = store.ca_cert_sha256_fingerprint()
    fp2 = MTLSStore(tmp_path).ca_cert_sha256_fingerprint()
    assert fp1 == fp2


# -- REST: выпуск/список/отзыв ---------------------------------------------


def test_issue_and_list_client_cert(client, user, user_headers):
    """Выпуск добавляет сертификат в список пользователя."""
    r = client.post(
        "/api/webdav/client-cert",
        json={"label": "my-pc"},
        headers=user_headers,
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["id"]
    assert len(body["fingerprint"]) == 64

    listing = client.get("/api/webdav/client-certs", headers=user_headers)
    assert listing.status_code == 200
    certs = listing.json()
    assert any(c["id"] == body["id"] for c in certs)


def test_download_client_cert(client, user, user_headers):
    """Скачивание возвращает PKCS#12 (.p12)."""
    body = client.post(
        "/api/webdav/client-cert", json={"label": "x"}, headers=user_headers
    ).json()
    dl = client.get(f"/api/webdav/client-cert/{body['id']}/download", headers=user_headers)
    assert dl.status_code == 200
    assert dl.headers.get("content-type", "").startswith("application/x-pkcs12")
    assert len(dl.content) > 0


def test_revoke_client_cert(client, user, user_headers):
    """Отзыв делает сертификат revoked=True."""
    body = client.post(
        "/api/webdav/client-cert", json={"label": "y"}, headers=user_headers
    ).json()
    rev = client.delete(f"/api/webdav/client-cert/{body['id']}", headers=user_headers)
    assert rev.status_code == 200
    listing = client.get("/api/webdav/client-certs", headers=user_headers).json()
    assert any(c["id"] == body["id"] and c["revoked"] for c in listing)


# -- WebDAV: авторизация по клиентскому сертификату ------------------------


def test_webdav_auth_by_client_cert(client, user, user_headers):
    """WebDAV пускает по клиентскому сертификату (mTLS) без пароля."""
    # Выпускаем сертификат через API, получаем его PEM (из файла на диске).
    from dsc_vfs_solvent.settings import AppSettings

    settings = AppSettings.load()
    body = client.post(
        "/api/webdav/client-cert", json={"label": "dav"}, headers=user_headers
    ).json()
    from dsc_vfs_solvent.api.deps import app_state

    store = MTLSStore(settings.data_dir)
    candidates = store.client_cert_paths(body["fingerprint"])
    cert_pem = next((p for p in candidates if p.name.endswith(".crt.pem")), None)
    assert cert_pem is not None and cert_pem.exists(), f"not found: {candidates}"
    cert_text = cert_pem.read_text(encoding="utf-8")

    from dsc_vfs_solvent.api.webdav_routes import WebDAVDispatch

    d = WebDAVDispatch(app_state.db, app_state.settings, None, 0, "")
    assert d._auth_client_cert(cert_text) is True
    assert d.user_id == user["user_id"]
    assert d.user_key is not None  # привязанный к сертификату ключ восстановлен


def test_webdav_auth_bad_cert_rejected(client):
    """Чужой/неизвестный сертификат не авторизует и отдаёт 401."""
    from dsc_vfs_solvent.api.deps import app_state

    # Сгенерируем сертификат для несуществующего user_id (9999) — не в БД.
    store = MTLSStore(app_state.settings.data_dir)
    cert_path, _p12, _fp = store.issue_client_cert(9999, "0" * 64)
    cert_text = cert_path.read_text(encoding="utf-8")

    r = client.request(
        "PROPFIND", "/dav/",
        headers={"X-SSL-Client-Cert": cert_text, "Depth": "0"},
    )
    assert r.status_code == 401
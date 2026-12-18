"""Автотесты API: аутентификация (регистрация, подтверждение e-mail, вход).

Фикстуры (email, capture_code, verified_token) определены в conftest.py.
"""

from __future__ import annotations

import pytest

PASSWORD = "secret-pass-123"


def test_register_creates_user_and_returns_token(client, email, capture_code):
    """Регистрация создаёт пользователя и возвращает пустой токен (до verify)."""
    resp = client.post(
        "/api/auth/register",
        json={"username": email, "password": PASSWORD},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["user"]["username"] == email
    assert body["token"] == ""  # токен не выдаётся до подтверждения e-mail


def test_verify_email_returns_token(client, email, capture_code):
    """После подтверждения e-mail выдаётся токен доступа."""
    client.post(
        "/api/auth/register",
        json={"username": email, "password": PASSWORD},
    )
    resp = client.post(
        "/api/auth/verify",
        json={"username": email, "code": capture_code["code"]},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["token"] != ""
    assert body["user"]["email_confirmed"] is True


def test_verify_email_rejects_wrong_code(client, email, capture_code):
    """Неверный код подтверждения отклоняется."""
    client.post(
        "/api/auth/register",
        json={"username": email, "password": PASSWORD},
    )
    resp = client.post(
        "/api/auth/verify",
        json={"username": email, "code": "000000"},
    )
    assert resp.status_code == 400, resp.text


def test_login_flow(client, verified_token, email):
    """Полный цикл: регистрация → подтверждение → вход → me → logout."""
    # Вход с правильным паролем.
    login = client.post(
        "/api/auth/login",
        json={"username": email, "password": PASSWORD},
    )
    assert login.status_code == 200, login.text

    # me по токену.
    me = client.get(
        "/api/auth/me",
        headers={"Authorization": f"Bearer {verified_token}"},
    )
    assert me.status_code == 200
    assert me.json()["username"] == email

    # Неверный пароль → 401.
    bad = client.post(
        "/api/auth/login",
        json={"username": email, "password": "wrooong"},
    )
    assert bad.status_code == 401


def test_logout_revokes_token(client, verified_token):
    """После logout токен перестаёт действовать."""
    headers = {"Authorization": f"Bearer {verified_token}"}

    assert client.get("/api/auth/me", headers=headers).status_code == 200
    logout = client.post("/api/auth/logout", headers=headers)
    assert logout.status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code in (401, 403)
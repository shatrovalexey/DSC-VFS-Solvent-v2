"""Автотесты API: аутентификация (регистрация, подтверждение e-mail, вход).

Фикстуры (email, capture_code, verified_token) определены в conftest.py.
"""

from __future__ import annotations

import pytest

from dsc_vfs_solvent.api.main import app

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


def test_login_flow(client, verified_token, email, capture_code):
    """Полный цикл входа: пароль → код 2FA → me → me по токену."""
    assert client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {verified_token}"}
    ).status_code == 200

    # Шаг 1: верный e-mail/пароль → challenge_id, токен не выдаётся.
    step1 = client.post(
        "/api/auth/login",
        json={"username": email, "password": PASSWORD},
    )
    assert step1.status_code == 200, step1.text
    body = step1.json()
    assert body["two_factor_required"] is True
    assert body["challenge_id"]
    # Код 2FA должен быть отправлен (перехвачен фикстурой).
    assert "login_2fa" in capture_code

    # Шаг 2: верный код → токен доступа.
    step2 = client.post(
        "/api/auth/login-2fa",
        json={
            "username": email,
            "code": capture_code["login_2fa"],
            "challenge_id": body["challenge_id"],
        },
    )
    assert step2.status_code == 200, step2.text
    token = step2.json()["token"]
    assert token != ""

    # me по выданному токену.
    me = client.get(
        "/api/auth/me", headers={"Authorization": f"Bearer {token}"}
    )
    assert me.status_code == 200
    assert me.json()["username"] == email

    # Неверный пароль → 401 на первом шаге.
    bad = client.post(
        "/api/auth/login",
        json={"username": email, "password": "wrooong"},
    )
    assert bad.status_code == 401


def test_login_2fa_rejects_wrong_code(client, email, capture_code):
    """Неверный код 2FA отклоняется на втором шаге."""
    client.post(
        "/api/auth/register",
        json={"username": email, "password": PASSWORD},
    )
    client.post(
        "/api/auth/verify",
        json={"username": email, "code": capture_code["code"]},
    )
    step1 = client.post(
        "/api/auth/login",
        json={"username": email, "password": PASSWORD},
    )
    assert step1.status_code == 200
    challenge_id = step1.json()["challenge_id"]

    resp = client.post(
        "/api/auth/login-2fa",
        json={
            "username": email,
            "code": "000000",
            "challenge_id": challenge_id,
        },
    )
    assert resp.status_code == 401, resp.text


def test_login_2fa_unknown_challenge(client, email, capture_code):
    """Неизвестный challenge_id отклоняется (одноразовость)."""
    client.post(
        "/api/auth/register",
        json={"username": email, "password": PASSWORD},
    )
    client.post(
        "/api/auth/verify",
        json={"username": email, "code": capture_code["code"]},
    )
    resp = client.post(
        "/api/auth/login-2fa",
        json={
            "username": email,
            "code": "123456",
            "challenge_id": "not-a-real-challenge",
        },
    )
    assert resp.status_code == 401, resp.text


def test_login_in_dev_mode_returns_token_immediately(client, email, capture_code):
    """В dev (APP_ENV=dev) 2FA отключена: /auth/login выдаёт токен сразу."""
    from dsc_vfs_solvent.api import deps
    from dsc_vfs_solvent.settings import AppSettings

    dev_settings = AppSettings.load().model_copy(update={"app_env": "dev"})
    app.dependency_overrides[deps.get_app_settings] = lambda: dev_settings
    try:
        # Зарегистрироваться и подтвердить e-mail в prod-режиме? Нет: register
        # не зависит от app_env; создаём пользователя и подтверждаем.
        client.post(
            "/api/auth/register",
            json={"username": email, "password": PASSWORD},
        )
        client.post(
            "/api/auth/verify",
            json={"username": email, "code": capture_code["code"]},
        )
        resp = client.post(
            "/api/auth/login",
            json={"username": email, "password": PASSWORD},
        )
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["token"] != ""
        assert "two_factor_required" not in body
        # Токен действует.
        me = client.get(
            "/api/auth/me",
            headers={"Authorization": f"Bearer {body['token']}"},
        )
        assert me.status_code == 200
        assert me.json()["username"] == email
    finally:
        app.dependency_overrides.pop(deps.get_app_settings, None)


def test_logout_revokes_token(client, verified_token):
    """После logout токен перестаёт действовать."""
    headers = {"Authorization": f"Bearer {verified_token}"}

    assert client.get("/api/auth/me", headers=headers).status_code == 200
    logout = client.post("/api/auth/logout", headers=headers)
    assert logout.status_code == 200
    assert client.get("/api/auth/me", headers=headers).status_code in (401, 403)
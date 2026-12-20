"""Автотесты WebDAV-шлюза.

Без user_key (кэш keyring пуст в тестах) операции чтения/записи файла
(GET/PUT) недоступны — тестируем работающее без ключа: OPTIONS, PROPFIND,
MKCOL, DELETE папки, авторизацию.
"""

from __future__ import annotations

import base64


def _headers(user_email: str, password: str = "secret-pass-123", **extra) -> dict:
    raw = f"{user_email}:{password}"
    h = {"Authorization": "Basic " + base64.b64encode(raw.encode()).decode()}
    h.update(extra)
    return h


def test_option_without_auth(client):
    """OPTIONS /dav/ работает без авторизации (объявление возможностей)."""
    r = client.request("OPTIONS", "/dav/")
    assert r.status_code == 200
    assert "PROPFIND" in r.headers.get("allow", "")
    assert "MKCOL" in r.headers.get("allow", "")


def test_unauthorized_propfind(client):
    """PROPFIND /dav/ без Basic-Auth — 401 с WWW-Authenticate Basic."""
    r = client.request("PROPFIND", "/dav/")
    assert r.status_code == 401
    assert r.headers.get("www-authenticate", "").startswith("Basic")


def test_unauthorized_bad_credentials(client, user):
    """PROPFIND с неверным паролем — 401."""
    bad = {"Authorization": "Basic " + base64.b64encode(b"a@b.c:wrong").decode()}
    r = client.request("PROPFIND", "/dav/", headers=bad)
    assert r.status_code == 401


def test_propfind_root_authenticated(client, user):
    """PROPFIND корня авторизованного пользователя — 207 multistatus."""
    r = client.request(
        "PROPFIND",
        "/dav/",
        headers=_headers(user["email"], Depth="0"),
    )
    assert r.status_code == 207, r.text
    assert "multistatus" in r.text


def test_mkcol_and_delete_folder(client, user):
    """MKCOL создаёт папку, DELETE её удаляет."""
    h = _headers(user["email"])
    r = client.request("MKCOL", "/dav/foldera", headers=h)
    assert r.status_code == 201, r.text
    # Теперь она видна в PROPFIND.
    pf = client.request("PROPFIND", "/dav/", headers=_headers(user["email"], Depth="1"))
    assert pf.status_code == 207 and "foldera" in pf.text
    # Удаляем.
    dl = client.request("DELETE", "/dav/foldera", headers=h)
    assert dl.status_code == 204
    pf2 = client.request("PROPFIND", "/dav/", headers=_headers(user["email"], Depth="1"))
    assert "foldera" not in pf2.text


def test_delete_missing_404(client, user):
    """DELETE отсутствующего пути — 404."""
    r = client.request("DELETE", "/dav/does-not-exist", headers=_headers(user["email"]))
    assert r.status_code == 404


def test_basic_auth_restores_user_key_independent_of_web(client, user):
    """WebDAV восстанавливает user_key из пароля без веб-входа/X-VFS-Key.

    Ключ пользователя хранится в БД зашифрованным паролем (key_cipher).
    При Basic-авторизации сервер разворачивает его сам, поэтому WebDAV-клиент
    может читать/писать файлы независимо от веб-сессии. До этого без передачи
    X-VFS-Key через браузер менеджер хранилища был бы None.
    """
    from dsc_vfs_solvent.api.deps import app_state
    from dsc_vfs_solvent.api.webdav_routes import WebDAVDispatch

    # Пользователь не передал X-VFS-Key — только Basic-пароль.
    d = WebDAVDispatch(app_state.db, app_state.settings, 0, "")
    basic = "Basic " + base64.b64encode(f"{user['email']}:secret-pass-123".encode()).decode()
    assert d._auth_basic_ok(basic) is True
    # Ключ восстановлен независимо от веб-входа → менеджер для чтения/записи готов.
    assert d.svc.has_key(d.user_id) is True
    assert d.manager is not None
"""Автотесты API: учётные записи хранилищ (CRUD без реальной связи).

Проверка соединения при сохранении (settings.verify_account_on_save)
заменяется стабом, чтобы тесты не зависели от реальных FTP/S3 и т.п.
"""

from __future__ import annotations

from dsc_vfs_solvent.api import routes
from dsc_vfs_solvent.storage.base import StorageError

ACC = {
    "driver": "ftp",
    "host": "storage.example.com",
    "login": "user",
    "password": "p@ssword",
    "label": "Тест-FTP",
    "enabled": True,
}


def _stub_driver(monkeypatch):
    """Заменить проверку подключения аккаунта no-op стабом."""
    monkeypatch.setattr(routes, "_prepare_account_driver", lambda *a, **k: None)


def test_create_and_list_accounts(client, user_headers, monkeypatch):
    """Создание аккаунта и получение его в списке."""
    _stub_driver(monkeypatch)
    created = client.post("/api/accounts", json=ACC, headers=user_headers)
    assert created.status_code == 200, created.text
    body = created.json()
    assert body["driver"] == "ftp"
    assert body["host"] == ACC["host"]
    assert "password" not in body  # пароль не возвращается

    listed = client.get("/api/accounts", headers=user_headers)
    assert listed.status_code == 200
    assert any(a["host"] == ACC["host"] for a in listed.json())


def test_create_account_invalid_driver(client, user_headers, monkeypatch):
    """Неизвестный тип драйвера отклоняется на валидации."""
    _stub_driver(monkeypatch)
    resp = client.post(
        "/api/accounts",
        json={**ACC, "driver": "nope"},
        headers=user_headers,
    )
    assert resp.status_code == 400, resp.text


def test_update_account(client, user_headers, monkeypatch):
    """Обновление аккаунта (PATCH) применяет изменения."""
    _stub_driver(monkeypatch)
    created = client.post("/api/accounts", json=ACC, headers=user_headers).json()
    resp = client.patch(
        f"/api/accounts/{created['id']}",
        json={"label": "Новый ярлык", "host": ACC["host"], "login": ACC["login"]},
        headers=user_headers,
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["label"] == "Новый ярлык"


def test_delete_account(client, user_headers, monkeypatch):
    """Удаление аккаунта без частей файлов проходит успешно."""
    _stub_driver(monkeypatch)
    created = client.post("/api/accounts", json=ACC, headers=user_headers).json()
    resp = client.delete(f"/api/accounts/{created['id']}", headers=user_headers)
    assert resp.status_code == 200, resp.text
    assert "удалён" in resp.json()["message"]


def test_check_account_marks_available(client, user_headers, monkeypatch):
    """«Проверить/перепроверить» при успешном prepare ставит available=True."""
    _stub_driver(monkeypatch)
    created = client.post("/api/accounts", json=ACC, headers=user_headers).json()
    assert created["available"] is None  # ещё не проверялся

    resp = client.post(
        f"/api/accounts/{created['id']}/check", headers=user_headers
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["available"] is True
    assert body["last_checked_at"] is not None


def test_check_account_marks_unavailable(client, user_headers, monkeypatch):
    """При сбое prepare «Проверить» ставит available=False + last_error."""
    _stub_driver(monkeypatch)  # создание аккаунта: соединение не проверяем
    created = client.post("/api/accounts", json=ACC, headers=user_headers).json()

    def _fail(*a, **k):
        raise StorageError("не удалось подключиться: timeout")

    monkeypatch.setattr(routes, "_prepare_account_driver", _fail)
    resp = client.post(
        f"/api/accounts/{created['id']}/check", headers=user_headers
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["available"] is False
    assert body["last_error"]
    assert body["last_checked_at"] is not None
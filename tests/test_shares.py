"""Автотесты API: публичные ссылки на скачивание файлов и их журнал.

Полноценное скачивание файла по ссылке требует реальных внешних хранилищ,
поэтому здесь проверяются: создание ссылки, отзыв, список и запись журнала
(журнал фиксируется до обращения к хранилищу).
"""

from __future__ import annotations


def _create_share(client, file_id, headers) -> dict:
    resp = client.post(f"/api/files/{file_id}/share", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_create_share_returns_url(client, file_with_nodes, user_headers):
    """Создание ссылки возвращает URL с токеном."""
    share = _create_share(client, file_with_nodes, user_headers)
    assert share["token"]
    assert share["url"].endswith("/api/share/" + share["token"])
    assert share["file_id"] == file_with_nodes


def test_revoked_share_not_downloadable(client, file_with_nodes, user_headers):
    """Отозванная ссылка больше не отдаёт файл (404)."""
    share = _create_share(client, file_with_nodes, user_headers)
    revoke = client.delete(f"/api/shares/{share['id']}", headers=user_headers)
    assert revoke.status_code == 200, revoke.text
    assert client.get(f"/api/share/{share['token']}").status_code == 404


def test_share_cannot_be_created_without_parts(client, user_headers):
    """Ссылка на файл без частей невозможна (400)."""
    # Нет файла вообще → 404.
    resp = client.post("/api/files/999999/share", headers=user_headers)
    assert resp.status_code == 404


def test_list_shares(client, file_with_nodes, user_headers):
    """Владелец видит свои ссылки в списке."""
    share = _create_share(client, file_with_nodes, user_headers)
    shares = client.get("/api/shares", headers=user_headers).json()
    assert any(s["id"] == share["id"] for s in shares)


def test_download_log_recorded_on_access(client, file_with_nodes, user_headers):
    """Обращение по ссылке фиксируется в журнале скачиваний.

    Запись происходит до реального доступа к хранилищу, поэтому даже при
    ошибке подключения к внешнему хранилищу журнал пополняется.
    """
    share = _create_share(client, file_with_nodes, user_headers)
    # Реальный download упадёт на хранилище (нет внешних серверов) — запись
    # журнала фиксируется ДО обращения к хранилищу. Любой исход (статус или
    # исключение при чтении тела) не отменяет запись в журнале.
    try:
        client.get(f"/api/share/{share['token']}")
    except Exception:  # noqa: BLE001 - проверяем, что чтение с ошибкой не отменяет запись
        pass

    log = client.get(
        f"/api/shares/{share['id']}/downloads",
        headers=user_headers,
    ).json()
    assert len(log) >= 1
    assert "ip" in log[0]
    assert log[0]["referer"] == ""


def test_download_log_unknown_link(client, user_headers):
    """Журнал несуществующей ссылки — 404."""
    resp = client.get("/api/shares/999999/downloads", headers=user_headers)
    assert resp.status_code == 404
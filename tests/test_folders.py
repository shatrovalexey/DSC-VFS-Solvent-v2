"""Автотесты API: «честные папки» (дерево, создание/переименование/перемещение)."""

from __future__ import annotations


def _headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_create_folder_in_root(client, verified_token):
    """Создание папки в корне возвращает путь."""
    resp = client.post(
        "/api/files/folders",
        json={"name": "work"},
        headers=_headers(verified_token),
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["name"] == "work"
    assert body["parent_id"] is None
    assert body["path"] == "work"


def test_nested_folder_create(client, verified_token):
    """Создание вложенной папки строит путь и сохраняет родителя."""
    root = client.post(
        "/api/files/folders",
        json={"name": "a"},
        headers=_headers(verified_token),
    ).json()
    nested = client.post(
        "/api/files/folders",
        json={"name": "b", "parent_id": root["id"]},
        headers=_headers(verified_token),
    )
    assert nested.status_code == 201, nested.text
    assert nested.json()["path"] == "a/b"


def test_rename_folder_updates_path(client, verified_token):
    """Переименование папки изменяет её путь."""
    fld = client.post(
        "/api/files/folders",
        json={"name": "old"},
        headers=_headers(verified_token),
    ).json()
    renamed = client.patch(
        f"/api/files/folders/{fld['id']}",
        json={"name": "new"},
        headers=_headers(verified_token),
    )
    assert renamed.status_code == 200, renamed.text
    assert renamed.json()["name"] == "new"
    assert renamed.json()["path"] == "new"


def test_move_folder_reparents(client, verified_token):
    """Перемещение папки меняет родителя и путь."""
    a = client.post(
        "/api/files/folders", json={"name": "a"}, headers=_headers(verified_token)
    ).json()
    b = client.post(
        "/api/files/folders", json={"name": "b"}, headers=_headers(verified_token)
    ).json()
    moved = client.post(
        f"/api/files/folders/{b['id']}/move",
        json={"parent_id": a["id"]},
        headers=_headers(verified_token),
    )
    assert moved.status_code == 200, moved.text
    assert moved.json()["path"] == "a/b"


def test_folder_tree_lists_directories(client, verified_token):
    """Дерево папок возвращает все папки с путями."""
    client.post("/api/files/folders", json={"name": "x"}, headers=_headers(verified_token))
    client.post("/api/files/folders", json={"name": "y"}, headers=_headers(verified_token))
    tree = client.get("/api/files/folders/tree", headers=_headers(verified_token))
    assert tree.status_code == 200, tree.text
    names = {f["name"] for f in tree.json()}
    assert {"x", "y"} <= names


def test_delete_folder(client, verified_token):
    """Удаление папки убирает её из списка."""
    fld = client.post(
        "/api/files/folders",
        json={"name": "temp"},
        headers=_headers(verified_token),
    ).json()
    resp = client.delete(
        f"/api/files/folders/{fld['id']}",
        headers=_headers(verified_token),
    )
    assert resp.status_code == 200, resp.text
    tree = client.get("/api/files/folders/tree", headers=_headers(verified_token)).json()
    assert all(f["id"] != fld["id"] for f in tree)


def test_delete_missing_folder_404(client, verified_token):
    """Удаление несуществующей/чужой папки — 404."""
    resp = client.delete(
        "/api/files/folders/00000000-0000-0000-0000-000000000000",
        headers=_headers(verified_token),
    )
    assert resp.status_code == 404
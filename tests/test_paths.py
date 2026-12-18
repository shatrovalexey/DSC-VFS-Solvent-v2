"""Автотесты API: единый резолвер пути и перемещение файла между папками.

Файлы/папки создаются напрямую в БД (без внешних хранилищ), как в
`file_with_nodes`, затем проверяются REST-маршруты.
"""

from __future__ import annotations

import uuid

import pytest

from dsc_vfs_solvent.api import deps
from dsc_vfs_solvent import models


@pytest.fixture()
def pw(user):
    """Сервисный доступ к БД и id пользователя для прямого создания записей."""
    yield deps.app_state.db, user["user_id"]


def _make_folder(db, user_id, name, parent_id=None):
    from dsc_vfs_solvent.models import Folder

    with db.session() as s:
        f = Folder(user_id=user_id, name=name, parent_id=parent_id)
        s.add(f)
        s.flush()
        return f.id


def _make_file(db, user_id, name, folder="", folder_id=None):
    from dsc_vfs_solvent.models import FileItem

    with db.session() as s:
        item = FileItem(
            user_id=user_id,
            name=name,
            folder=folder,
            folder_id=folder_id,
            size=4,
            replication="low",
        )
        s.add(item)
        s.flush()
        return item.id


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


def test_resolve_root(client, verified_token):
    """Корневой путь резолвится в папку (folder_id=None)."""
    r = client.get("/api/files/path/resolve?path=", headers=_headers(verified_token))
    assert r.status_code == 200, r.text
    assert r.json()["kind"] == "folder"
    assert r.json()["folder_id"] is None


def test_resolve_folder_and_file(client, verified_token, pw):
    """Резолвер различает папку и файл по полному пути."""
    db, uid = pw
    folder = _make_folder(db, uid, "docs")
    _make_file(db, uid, "readme.md", folder="docs", folder_id=folder)

    f = client.get("/api/files/path/resolve?path=docs", headers=_headers(verified_token))
    assert f.status_code == 200, f.text
    assert f.json()["kind"] == "folder"
    assert f.json()["folder_id"] == folder

    file = client.get(
        "/api/files/path/resolve?path=docs/readme.md", headers=_headers(verified_token)
    )
    assert file.status_code == 200, file.text
    assert file.json()["kind"] == "file"
    assert file.json()["file_id"] is not None


def test_resolve_missing_404(client, verified_token):
    """Несуществующий путь — 404."""
    r = client.get(
        "/api/files/path/resolve?path=no/such/path", headers=_headers(verified_token)
    )
    assert r.status_code == 404


def test_move_file_between_folders(client, verified_token, pw):
    """move_file переносит файл и обновляет строку folder."""
    db, uid = pw
    folder_a = _make_folder(db, uid, "a")
    folder_b = _make_folder(db, uid, "b")
    fid = _make_file(db, uid, "x.txt", folder="a", folder_id=folder_a)

    r = client.post(
        f"/api/files/{fid}/move",
        json={"folder_id": folder_b},
        headers=_headers(verified_token),
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["folder_id"] == folder_b
    assert body["folder"] == "b"

    # Резолвер нового пути находит файл.
    moved = client.get(
        "/api/files/path/resolve?path=b/x.txt", headers=_headers(verified_token)
    )
    assert moved.status_code == 200, moved.text
    assert moved.json()["kind"] == "file"
    assert moved.json()["file_id"] == fid


def test_move_file_to_root(client, verified_token, pw):
    """move_file с folder_id=null возвращает файл в корень."""
    db, uid = pw
    folder = _make_folder(db, uid, "rootish")
    fid = _make_file(db, uid, "top.txt", folder="rootish", folder_id=folder)

    r = client.post(
        f"/api/files/{fid}/move",
        json={"folder_id": None},
        headers=_headers(verified_token),
    )
    assert r.status_code == 200, r.text
    assert r.json()["folder_id"] is None
    assert r.json()["folder"] == ""
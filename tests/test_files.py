"""Автотесты API: файлы (список, валидация загрузки, пакетные операции).

Загрузка/скачивание реального файла требует внешних хранилищ — для тестов
`StabManager` (см. conftest) подменяет StorageManager.
"""

from __future__ import annotations


def test_list_files_empty(client, verified_token):
    """У нового пользователя список файлов пуст."""
    resp = client.get(
        "/api/files",
        headers={"Authorization": f"Bearer {verified_token}"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json() == []


def test_upload_invalid_replication(client, verified_token):
    """Загрузка с недопустимым уровнем репликации отклоняется (400)."""
    data = b"hello world file content"
    resp = client.post(
        "/api/files?replication=bogus",
        headers={"Authorization": f"Bearer {verified_token}"},
        files={"file": ("test.txt", data, "text/plain")},
    )
    # 400 — серверная валидация; 422 — pydantic не принимает значение query.
    assert resp.status_code in (400, 422), resp.text


def test_bulk_delete_uses_storage(client, verified_token, stub_storage):
    """Пакетное удаление файлов вызывает purge в StorageManager."""
    resp = client.post(
        "/api/files/bulk-delete",
        headers={"Authorization": f"Bearer {verified_token}"},
        json={
            "file_ids": [
                "11111111-1111-4111-8111-111111111111",
                "22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333",
            ]
        },
    )
    assert resp.status_code == 200, resp.text
    assert stub_storage.purged == [
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "33333333-3333-4333-8333-333333333333",
    ]


def test_upload_requires_filename(client, verified_token):
    """Мультипарт-загрузка без имени файла отклоняется (4xx)."""
    resp = client.post(
        "/api/files",
        headers={"Authorization": f"Bearer {verified_token}"},
        files={"file": ("", b"", "text/plain")},
    )
    assert resp.status_code in (400, 422), resp.text
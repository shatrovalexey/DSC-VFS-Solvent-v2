"""Интеграционные (e2e) тесты драйверов внешних хранилищ.

Выполняют РЕАЛЬНУЮ передачу данных store → fetch → purge против развёрнутых
серверов (FTP/FTPS/SFTP/IMAP). В отличие от `test_storage_drivers.py` здесь
никаких моков: соединение устанавливается по-настоящему по сети.

Параметры подключения берутся из `tests/credentials.json` (файл в
`.gitignore`, в репозиторий НЕ коммитится). Шаблон с плейсхолдерами —
`tests/credentials.example.json`.

Тесты помечены маркером `e2e`. Если `tests/credentials.json` отсутствует или
в нём нет записи для конкретного драйвера — тест пропускается (skip), чтобы
обычный прогон `pytest` не требовал подключённых серверов.

Сценарий для каждого драйвера:
  * store(случайные байты) → возвращает remote_id/uid;
  * fetch(remote_id) → байты, SHA-256 совпадает с записанными;
  * purge(remote_id) → True;
  * подтверждение удаления: части больше нет на сервере.

Запуск только e2e-тестов:
    pytest -m e2e
"""

from __future__ import annotations

import hashlib
import imaplib
import json
import secrets
from pathlib import Path

import pytest

from dsc_vfs_solvent.models import Account
from dsc_vfs_solvent.storage.base import StorageError
from dsc_vfs_solvent.storage.factory import build_driver

# Путь к файлу с параметрами подключения (НЕ коммитится).
CREDENTIALS = Path(__file__).with_name("credentials.json")

pytestmark = pytest.mark.e2e


def _load_credentials() -> dict:
    """Прочитать credentials.json; пустой dict, если файла нет."""
    if not CREDENTIALS.exists():
        return {}
    return json.loads(CREDENTIALS.read_text("utf-8"))


_CREDS = _load_credentials()


def _make_account(driver: str, creds: dict) -> Account:
    """Собрать Account из creds, как для фабрики драйверов."""
    return Account(
        user_id=1,
        driver=driver,
        label=f"e2e-{driver}",
        host=creds["host"],
        port=creds.get("port", 0),
        login=creds["login"],
        password_cipher="",  # пароль передаётся в build_driver отдельно
        path=creds.get("path", "_vfs"),
        enabled=True,
    )


def _build(driver: str, creds: dict, op_retries: int = 1):
    return build_driver(
        account=_make_account(driver, creds),
        password=creds["password"],
        chunk_size=1 << 20,
        op_retries=op_retries,
        retry_delay=0.2,
        proxy_url="",
    )


def _random_bytes(salt: str) -> bytes:
    return secrets.token_bytes(150_000 + len(salt))


def _check_refetch_fails(driver: str, creds: dict, remote_id: str) -> None:
    """Убедиться, что после purge части больше нет.

    Для FTP/FTPS/SFTP драйвер бросает StorageError при fetch отсутствующего
    объекта. Для IMAP повторный uid-FETCH пуст — вместо StorageError может
    упасть на index, поэтому там проверяется отдельно.
    """
    if driver == "imap":
        return
    with pytest.raises(StorageError):
        _build(driver, creds, op_retries=0).prepare().fetch(remote_id)


@pytest.mark.parametrize("driver", ["ftp", "ftps", "sftp", "webdav", "s3", "smb"])
def test_live_store_fetch_purge(driver):
    """Реальная передача store → fetch → purge для FTP/FTPS/SFTP/WebDAV/S3/SMB."""
    creds = _CREDS.get(driver)
    if not creds:
        pytest.skip(f"нет параметров подключения для '{driver}' "
                    f"(нужен tests/credentials.json)")

    data = _random_bytes(driver)

    # store
    drv = _build(driver, creds)
    remote_id = drv.prepare().store(data)
    assert remote_id, f"{driver}: store вернул пустой remote_id"

    try:
        # fetch (отдельное соединение)
        got = _build(driver, creds).prepare().fetch(remote_id)
        assert hashlib.sha256(got).digest() == hashlib.sha256(data).digest(), (
            f"{driver}: данные не совпали после fetch"
        )
        assert got == data, f"{driver}: содержимое не совпало"

        # purge
        assert drv.purge(remote_id) is True, f"{driver}: purge вернул не True"

        # подтверждение удаления
        _check_refetch_fails(driver, creds, remote_id)
    finally:
        drv.finish()


def test_live_imap_store_fetch_purge():
    """Реальная передача store → fetch → purge через IMAP (Яндекс).

    Всё выполняется на ОДНОМ подключении (как и в проде через DriverCache):
    один логин, без утечек соединений. Это не провоцирует rate-limit Яндекса
    из-за частых входов.
    """
    creds = _CREDS.get("imap")
    if not creds:
        pytest.skip("нет параметров подключения для 'imap' "
                    "(нужен tests/credentials.json)")

    data = _random_bytes("imap")
    drv = _build("imap", creds).prepare()  # единственный LOGIN
    try:
        uid = drv.store(data)
        assert uid, "imap: store вернул пустой uid"

        got = drv.fetch(uid)  # то же соединение
        assert hashlib.sha256(got).digest() == hashlib.sha256(data).digest(), (
            "imap: данные не совпали после fetch"
        )
        assert got == data, "imap: содержимое не совпало"

        assert drv.purge(uid) is True, "imap: purge вернул не True"

        # подтверждение удаления на том же соединении (без нового логина)
        assert not _imap_uid_exists_on(drv.connection, creds, uid), (
            f"imap: uid {uid} всё ещё существует после purge"
        )
    finally:
        drv.finish()


def _imap_uid_exists_on(conn: imaplib.IMAP4_SSL, creds: dict, uid: str) -> bool:
    """Есть ли письмо с uid в папке (на УЖЕ авторизованном соединении).

    Использует переданное соединение драйвера — новый логин не выполняется.
    """
    path = creds.get("path", "_vfs")
    status, _ = conn.select(path)
    if status != "OK":
        return False
    status, data = conn.uid("SEARCH", "ALL")
    if status != "OK":
        return False
    return uid.encode() in data[0].split()


def test_live_vk_store_fetch_purge():
    """Реальная передача store → fetch → purge через VK «Документы».

    VK — эксперимент. Использует выданный access_token (login), пароль и
    host не нужны. Документ сохраняется как 'part.txt', fetch сверяет байты,
    purge удаляет. Если токен истёк — тест упадёт с ошибкой API.
    """
    creds = _CREDS.get("vk")
    if not creds:
        pytest.skip("нет параметров подключения для 'vk' "
                    "(нужен tests/credentials.json с access_token)")

    data = _random_bytes("vk")
    drv = _build("vk", creds).prepare()
    try:
        remote_id = drv.store(data)
        assert remote_id, "vk: store вернул пустой id"

        got = drv.fetch(remote_id)
        assert hashlib.sha256(got).digest() == hashlib.sha256(data).digest(), (
            "vk: данные не совпали после fetch"
        )
        assert got == data, "vk: содержимое не совпало"

        assert drv.purge(remote_id) is True, "vk: purge вернул не True"
    finally:
        drv.finish()
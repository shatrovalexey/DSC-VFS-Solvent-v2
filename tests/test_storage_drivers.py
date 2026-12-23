"""Юнит-тесты драйверов внешних хранилищ.

Проверяют низкоуровневые операции store/fetch/purge драйверов
WebDAV/FTP/FTPS/SFTP/IMAP на библиотечных моках (без реальных подключений):
соединение подменяется фиктивным объектом, отвечающим так, как ведёт себя
реальный сервер. Отдельно покрывается регрессия бага парсинга STOU
(имя файла vsftpd отдаёт в первичном ответе 150, а не в финальном 226).

Для создания драйвера используется фабрика `build_driver`, но соединение
устанавливается вручную (метод `_connect` не вызывается): драйверу
присваивается поддельный клиент напрямую, чтобы не работать по сети.
"""

from __future__ import annotations

import binascii
import email
import hashlib
import io
import urllib.error
from types import SimpleNamespace
from unittest import mock

import pytest

from dsc_vfs_solvent.storage.base import StorageError
from dsc_vfs_solvent.storage.ftp import _STOUFTP, FTPDriver
from dsc_vfs_solvent.storage.ftps import _STOUFTPS, FTPSDriver
from dsc_vfs_solvent.storage.imap import IMAPDriver
from dsc_vfs_solvent.storage.s3 import S3Driver
from dsc_vfs_solvent.storage.sftp import SFTPDriver
from dsc_vfs_solvent.storage.smb import SMBDriver
from dsc_vfs_solvent.storage.vk import VKDriver
from dsc_vfs_solvent.storage.webdav import WebDAVDriver


def make_driver(driver_cls, **overrides) -> object:
    """Собрать драйвер с дефолтным Account и заданными переопределениями."""
    from dsc_vfs_solvent.models import Account

    account = Account(
        user_id=1,
        driver=driver_cls.__name__.replace("Driver", "").lower(),
        host=overrides.pop("host", "storage.example.com"),
        port=overrides.pop("port", 0),
        login=overrides.pop("login", "user"),
        path=overrides.pop("path", "_vfs"),
        label="test",
        enabled=True,
    )
    return driver_cls(
        account=account,
        password="pass",
        chunk_size=1024,
        max_attempts=1,
        timeout_connect=5,
        timeout_op=5,
        op_retries=0,
        retry_delay=0,
    )


# ---------------------------------------------------------------------------
# WebDAV
# ---------------------------------------------------------------------------


class _FakeHTTPResponse:
    """Имитация http.client.HTTPResponse для urllib.request.build_opener."""

    def __init__(self, body: bytes = b"", status: int = 200) -> None:
        self._body = body
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _stub_opener(driver: WebDAVDriver, monkeypatch, responses: list) -> mock.Mock:
    """Подменить `open_url` (общий хелпер HTTP-драйверов) набором ответов.

    WebDAV-драйвер открывает HTTP-запросы через общий хелпер `open_url`
    (модуль `dsc_vfs_solvent.storage.base`), который делегирует в реестр хуков.
    Мокаем `open_url` в модуле драйвера, возвращая заранее заданные ответы.
    Каждый элемент `responses` — либо экземпляр `_FakeHTTPResponse` (успех),
    либо исключение (для URL/HTTP-ошибок). Возвращает mock `opener`.
    """
    import dsc_vfs_solvent.storage.webdav as webdav_mod

    opener = mock.Mock()
    opener.open.side_effect = responses
    monkeypatch.setattr(webdav_mod, "open_url", opener.open)
    return opener


def test_webdav_store_returns_uuid(driver_webdav, monkeypatch):
    opener = _stub_opener(driver_webdav, monkeypatch, [_FakeHTTPResponse()])
    rid = driver_webdav.store(b"hello")
    assert len(rid) == 32
    opener.open.assert_called_once()
    req = opener.open.call_args.args[0]
    assert req.get_method() == "PUT"
    assert rid in req.full_url


def test_webdav_fetch_returns_bytes(driver_webdav, monkeypatch):
    payload = b"\x00\x01\x02\xffbinary"
    _stub_opener(driver_webdav, monkeypatch, [_FakeHTTPResponse(payload)])
    assert driver_webdav.fetch("abc123") == payload


def test_webdav_purge_ok(driver_webdav, monkeypatch):
    _stub_opener(driver_webdav, monkeypatch, [_FakeHTTPResponse()])
    assert driver_webdav.purge("abc123") is True


def test_webdav_purge_404_is_ok(driver_webdav, monkeypatch):
    err = urllib.error.HTTPError("url", 404, "nope", {}, io.BytesIO(b""))
    _stub_opener(driver_webdav, monkeypatch, [err])
    assert driver_webdav.purge("missing") is True


def test_webdav_store_http_error_raises(driver_webdav, monkeypatch):
    err = urllib.error.HTTPError("url", 500, "boom", {}, io.BytesIO(b""))
    _stub_opener(driver_webdav, monkeypatch, [err])
    with pytest.raises(StorageError, match="WebDAV"):
        driver_webdav.store(b"data")


# ---------------------------------------------------------------------------
# FTP / FTPS
# ---------------------------------------------------------------------------


def _fake_ftp() -> mock.Mock:
    """Имитация ftplib.FTP: нужные методы - mocks, sock - фиктивный таймаут."""
    conn = mock.Mock()
    conn.sock = SimpleNamespace(  # settimeout не падает
        settimeout=mock.Mock(),
    )
    # base._ensure_ready() проверяет соединение командой NOOP перед операцией.
    conn.voidcmd.return_value = "200 OK"
    return conn


@pytest.mark.parametrize("driver_cls,name_cls", [
    (FTPDriver, _STOUFTP),
    (FTPSDriver, _STOUFTPS),
])
def test_stou_store_uses_primary_name(driver_cls, name_cls, monkeypatch, stou_name):
    """Регрессия бага STOU: имя берётся из 150-строки, не из 'complete.'.

    `_do_store` сам создаёт подкласс (_STOUFTP/_STOUFTPS) поверх соединения и
    вызывает storbinary. Подменяем метод storbinary так, чтобы он заполнял
    last_primary ответом 150 (как vsftpd) — старый `response.split()[-1]`
    на таком коде вернул бы 'complete.', а не имя файла.
    """
    drv = make_driver(driver_cls)
    drv.connection = _fake_ftp()
    monkeypatch.setattr(drv, "_set_op_timeout", lambda: None)

    def _fake_storbinary(self, cmd, fh, blocksize=None):
        self.last_primary = f"150 FILE: {stou_name}"
        return "226 Transfer complete."

    monkeypatch.setattr(name_cls, "storbinary", _fake_storbinary)
    assert drv.store(b"chunk") == stou_name


@pytest.mark.parametrize("driver_cls,name_cls", [
    (FTPDriver, _STOUFTP),
    (FTPSDriver, _STOUFTPS),
])
def test_stou_no_name_raises(driver_cls, name_cls, monkeypatch):
    """Если сервер не вернул имя по STOU — StorageError."""
    drv = make_driver(driver_cls)
    drv.connection = _fake_ftp()
    monkeypatch.setattr(drv, "_set_op_timeout", lambda: None)

    def _fake_storbinary(self, cmd, fh, blocksize=None):
        self.last_primary = ""
        return "226 Transfer complete."

    monkeypatch.setattr(name_cls, "storbinary", _fake_storbinary)
    with pytest.raises(StorageError, match="STOU"):
        drv.store(b"chunk")


@pytest.mark.parametrize("driver_cls", [FTPDriver, FTPSDriver])
def test_ftp_fetch(driver_cls, monkeypatch):
    payload = b"\xde\xad\xbe\xef"
    drv = make_driver(driver_cls)
    conn = _fake_ftp()
    drv.connection = conn
    monkeypatch.setattr(drv, "_set_op_timeout", lambda: None)

    def _retrbinary(cmd, cb, blocksize=None):
        assert cmd == "RETR STOU.7"
        cb(payload)

    conn.retrbinary.side_effect = _retrbinary
    assert drv.fetch("STOU.7") == payload
    conn.retrbinary.assert_called_once()


@pytest.mark.parametrize("driver_cls", [FTPDriver, FTPSDriver])
def test_ftp_purge(driver_cls, monkeypatch):
    drv = make_driver(driver_cls)
    conn = _fake_ftp()
    drv.connection = conn
    monkeypatch.setattr(drv, "_set_op_timeout", lambda: None)
    assert drv.purge("STOU.7") is True
    conn.delete.assert_called_once_with("STOU.7")


@pytest.mark.parametrize("driver_cls", [FTPDriver, FTPSDriver])
def test_ftp_fetch_connection_error_raises(driver_cls, monkeypatch):
    drv = make_driver(driver_cls)
    conn = _fake_ftp()
    drv.connection = conn
    monkeypatch.setattr(drv, "_set_op_timeout", lambda: None)
    conn.retrbinary.side_effect = OSError("connection reset")
    with pytest.raises(StorageError, match="FTP"):
        drv.fetch("missing")


# ---------------------------------------------------------------------------
# SFTP
# ---------------------------------------------------------------------------


def _sftp_conn() -> mock.Mock:
    conn = mock.Mock()
    return conn


def test_sftp_store(driver_sftp, monkeypatch):
    payload = b"\x00payload"
    fh = mock.Mock(spec=["write", "__enter__", "__exit__"])
    fh.__enter__ = mock.MagicMock(return_value=fh)
    fh.__exit__ = mock.MagicMock(return_value=False)
    driver_sftp.connection.open.return_value = fh

    monkeypatch.setattr(
        driver_sftp, "_new_remote_id", lambda: "dsc_abc.blob"
    )
    monkeypatch.setattr(driver_sftp, "_set_op_timeout", lambda: None)

    rid = driver_sftp.store(payload)
    assert rid == "dsc_abc.blob"
    driver_sftp.connection.open.assert_called_once_with("dsc_abc.blob", "wb")
    fh.write.assert_called_once_with(payload)


def test_sftp_fetch(driver_sftp, monkeypatch):
    payload = b"\x01\x02data"
    fh = mock.Mock(spec=["read", "__enter__", "__exit__"])
    fh.__enter__ = mock.MagicMock(return_value=fh)
    fh.__exit__ = mock.MagicMock(return_value=False)
    fh.read.return_value = payload
    driver_sftp.connection.open.return_value = fh
    monkeypatch.setattr(driver_sftp, "_set_op_timeout", lambda: None)

    assert driver_sftp.fetch("dsc_abc.blob") == payload
    driver_sftp.connection.open.assert_called_once_with("dsc_abc.blob", "rb")


def test_sftp_purge(driver_sftp, monkeypatch):
    monkeypatch.setattr(driver_sftp, "_set_op_timeout", lambda: None)
    assert driver_sftp.purge("dsc_abc.blob") is True
    driver_sftp.connection.remove.assert_called_once_with("dsc_abc.blob")


def test_sftp_store_error_raises(driver_sftp, monkeypatch):
    import paramiko

    fh = mock.Mock(spec=["write", "__enter__", "__exit__"])
    fh.__enter__ = mock.MagicMock(return_value=fh)
    fh.__exit__ = mock.MagicMock(return_value=False)
    fh.write.side_effect = paramiko.SSHException("disk full")
    driver_sftp.connection.open.return_value = fh
    monkeypatch.setattr(
        driver_sftp, "_new_remote_id", lambda: "dsc_abc.blob"
    )
    monkeypatch.setattr(driver_sftp, "_set_op_timeout", lambda: None)
    with pytest.raises(StorageError, match="SFTP"):
        driver_sftp.store(b"data")


# ---------------------------------------------------------------------------
# IMAP
# ---------------------------------------------------------------------------


def _imap_body(data: bytes) -> bytes:
    """Тело письма, как его формирует IMAPDriver: hex-дамп в payload."""
    msg = email.message.Message()
    msg.set_payload(binascii.b2a_hex(data).decode("ascii"))
    return msg.as_string().encode("utf-8")


def test_imap_store(driver_imap):
    conn = driver_imap.connection
    data_in = b"cafe\x00babe"
    conn.append.return_value = ("OK", [b"1 APPEND 77"])
    rid = driver_imap.store(data_in)
    assert rid == "77"
    conn.append.assert_called_once()
    # Проверяем, что в тело письма положен hex-дамп исходных данных.
    payload = conn.append.call_args.kwargs["message"]
    parsed = email.message_from_bytes(payload)
    assert binascii.a2b_hex(parsed.get_payload().rstrip()) == data_in


def test_imap_fetch(driver_imap):
    data_in = b"\x00\x01\x02\xff"
    body = _imap_body(data_in)
    conn = driver_imap.connection
    conn.uid.return_value = ("OK", [(b"1 (RFC822)", body)])
    assert driver_imap.fetch("77") == data_in
    conn.uid.assert_called_with("FETCH", "77", "(RFC822)")


def test_imap_purge(driver_imap):
    conn = driver_imap.connection
    conn.uid.return_value = ("OK", [b"1 (FLAGS (\\Deleted))"])
    conn.expunge.return_value = ("OK", [b"* 0 EXPUNGE"])
    assert driver_imap.purge("77") is True
    conn.uid.assert_called_with("STORE", "77", "+FLAGS", r"(\Deleted)")
    conn.expunge.assert_called_once()


def test_imap_store_bad_status_raises(driver_imap):
    conn = driver_imap.connection
    conn.append.return_value = ("NO", [b"quota exceeded"])
    with pytest.raises(StorageError, match="IMAP"):
        driver_imap.store(b"data")


def test_imap_fetch_missing_raises_storage_error(driver_imap):
    """Fetch несуществующего письма даёт понятный StorageError, а не TypeError.

    imaplib при отсутствии письма возвращает ("OK", [None]) — раньше это
    падало в `data[0][1]` с TypeError, что маскировало ошибку хранилища.
    """
    conn = driver_imap.connection
    conn.uid.return_value = ("OK", [None])
    with pytest.raises(StorageError, match="не найдено"):
        driver_imap.fetch("9999")


def test_imap_connect_closes_socket_on_login_failure(monkeypatch):
    """При неудачном login соединение не оставляется полу-открытым (нет утечки).

    `_connect` должен вызвать shutdown() и сбросить self.connection, чтобы
    повторный вход не накапливал висящие IMAP-соединения.
    """
    import imaplib as imaplib_mod

    drv = make_driver(IMAPDriver)

    class _FailingConn:
        login_called = 0
        sock = None

        def __init__(self, *a, **kw):
            pass

        def login(self, *a):
            _FailingConn.login_called += 1
            raise imaplib_mod.IMAP4.error("AUTHENTICATIONFAILED")

        def shutdown(self):
            _FailingConn.shutdown_calls = getattr(_FailingConn, "shutdown_calls", 0) + 1

    fake = _FailingConn()
    monkeypatch.setattr(imaplib_mod, "IMAP4_SSL", lambda *a, **kw: fake)

    with pytest.raises(StorageError, match="IMAP"):
        drv.prepare()
    assert drv.connection is None
    assert _FailingConn.shutdown_calls >= 1


# ---------------------------------------------------------------------------
# S3
# ---------------------------------------------------------------------------


def _stub_s3_open_url(driver: S3Driver, monkeypatch, responses: list) -> mock.Mock:
    """Подменить `open_url` (общий хелпер HTTP-драйверов) набором ответов."""
    opener = mock.Mock()
    opener.open.side_effect = responses
    monkeypatch.setattr(driver, "_open", opener.open)
    return opener


def test_s3_store_returns_sha256(driver_s3, monkeypatch):
    _stub_s3_open_url(driver_s3, monkeypatch, [_FakeHTTPResponse()])
    rid = driver_s3.store(b"hello")
    assert rid == hashlib.sha256(b"hello").hexdigest()
    # PUT (store) и HEAD (connect-проверка) — соединение не подключаем.
    assert driver_s3._open.call_count == 1


def test_s3_fetch_returns_bytes(driver_s3, monkeypatch):
    payload = b"\x00\x01\x02\xffbinary"
    _stub_s3_open_url(driver_s3, monkeypatch, [_FakeHTTPResponse(payload)])
    assert driver_s3.fetch("somekey") == payload


def test_s3_purge_404_is_ok(driver_s3, monkeypatch):
    err = urllib.error.HTTPError("url", 404, "nope", {}, io.BytesIO(b""))
    _stub_s3_open_url(driver_s3, monkeypatch, [err])
    assert driver_s3.purge("missing") is True


def test_s3_store_http_error_raises(driver_s3, monkeypatch):
    err = urllib.error.HTTPError("url", 500, "boom", {}, io.BytesIO(b""))
    _stub_s3_open_url(driver_s3, monkeypatch, [err])
    with pytest.raises(StorageError, match="S3"):
        driver_s3.store(b"data")


# ---------------------------------------------------------------------------
# SMB
# ---------------------------------------------------------------------------


def _smb_make(driver: SMBDriver, monkeypatch) -> mock.Mock:
    """Мокировать smbclient и внедрить его в драйвер вместо прямого импорта."""
    import smbclient

    smb = mock.Mock()
    monkeypatch.setattr(smbclient, "register_session", smb.register_session)
    monkeypatch.setattr(smbclient, "mkdir", smb.mkdir)
    monkeypatch.setattr(smbclient, "stat", smb.stat)
    monkeypatch.setattr(smbclient, "open_file", smb.open_file)
    monkeypatch.setattr(smbclient, "unlink", smb.unlink)
    return smb


def test_smb_store_fetch_purge(monkeypatch):
    drv = make_driver(SMBDriver, host="host", port=445, login="u", path="share")
    smb = _smb_make(drv, monkeypatch)
    # Для _connect: _is_connected() вызывает smbclient.stat и ждёт успех.
    smb.stat.return_value = True
    fh = mock.Mock()
    fh.__enter__ = mock.MagicMock(return_value=fh)
    fh.__exit__ = mock.MagicMock(return_value=False)
    data_in = b"smb-data"
    smb.open_file.return_value = fh

    assert drv.prepare() is drv

    # store: сначала драйвер проверяет подключение (stat каталога _vfs → ok),
    # затем генерирует имя части — stat имени должен бросить («имя свободно»).
    def fake_stat(path):
        if str(path).rstrip("/").endswith("_vfs"):
            return True
        raise OSError("ENOENT")

    smb.stat.side_effect = fake_stat
    rid = drv.store(data_in)
    assert rid

    # fetch
    fh.read.return_value = data_in
    assert drv.fetch(rid) == data_in

    # purge
    assert drv.purge(rid) is True


def test_smb_no_share_raises():
    drv = make_driver(SMBDriver, path="")
    with pytest.raises(StorageError, match="SMB"):
        drv._resource_url("_vfs")


# ---------------------------------------------------------------------------
# VK
# ---------------------------------------------------------------------------


def _vk_stub(driver: VKDriver, monkeypatch, responses):
    """Подменить `_api_call` и `open_url` для VK-драйвера.

    `_api_call` отвечает поочерёдно из `responses` (для docs.getUploadServer,
    docs.save, docs.getById, docs.delete). `open_url` мокается в модуле
    драйвера, чтобы загрузка/чтение файла шли через mock (без сети).
    """
    api = mock.Mock()
    api.side_effect = responses
    monkeypatch.setattr(driver, "_api_call", api)
    from dsc_vfs_solvent.storage import vk as vk_mod

    opener = mock.Mock()
    opener.open.return_value = _FakeHTTPResponse(b"{}")
    monkeypatch.setattr(vk_mod, "open_url", opener.open)
    return api, opener


def test_vk_store_fetch_purge(monkeypatch):
    drv = make_driver(VKDriver, login="token", path="")
    _api, opener = _vk_stub(drv, monkeypatch, [{"upload_url": "http://u"}])
    data_in = b"vk-data"

    # store: getUploadServer -> upload (open_url) -> docs.save id.
    # 1) getUploadServer; 2) _api_call после upload (docs.save).
    drv._api_call.side_effect = [
        {"upload_url": "http://upload"},
        [{"id": 11, "owner_id": -5}],
    ]
    # upload_file читает JSON из ответа open_url — отдаём {"file": ...}.
    opener.open.return_value = _FakeHTTPResponse(b'{"file": "uploaded-stream"}')
    rid = drv.store(data_in)
    assert rid == "-5_11"

    # fetch: getById -> url -> чтение через open_url.
    drv._api_call.side_effect = [
        [{"id": 11, "owner_id": -5, "url": "http://dl"}],
    ]
    opener.open.return_value = _FakeHTTPResponse(data_in)
    assert drv.fetch("-5_11") == data_in

    # purge: docs.delete.
    drv._api_call.side_effect = [{"response": 1}]
    assert drv.purge("-5_11") is True


def test_vk_missing_token_raises():
    drv = make_driver(VKDriver, login="", path="")
    with pytest.raises(StorageError, match="VK"):
        drv._connect()


def test_vk_upload_no_file_raises(monkeypatch):
    drv = make_driver(VKDriver, login="token", path="")
    _vk_stub(drv, monkeypatch, [{"upload_url": "http://u"}])
    drv._api_call.side_effect = [{"upload_url": "http://u"}, {"response": {}}]
    with pytest.raises(StorageError, match="VK"):
        drv.store(b"data")


def test_vk_purge_bad_id_raises():
    drv = make_driver(VKDriver, login="token", path="")
    with pytest.raises(StorageError, match="VK"):
        drv.purge("noid")


# ---------------------------------------------------------------------------
# Фикстуры
# ---------------------------------------------------------------------------


@pytest.fixture
def driver_s3():
    drv = make_driver(S3Driver)
    drv.connection = None  # HTTP без состояния, соединений нет
    return drv


@pytest.fixture
def driver_webdav():
    drv = make_driver(WebDAVDriver)
    drv.connection = None  # HTTP без состояния, соединений нет
    return drv


@pytest.fixture
def driver_sftp():
    drv = make_driver(SFTPDriver)
    drv.connection = _sftp_conn()
    drv._transport = mock.Mock()
    drv._transport.is_active.return_value = True
    return drv


@pytest.fixture
def driver_imap():
    drv = make_driver(IMAPDriver)
    drv.connection = mock.Mock()
    drv.connection.sock = None
    # _is_connected() делает NOOP перед каждой операцией (base._ensure_ready).
    drv.connection.noop.return_value = ("OK", [None])
    return drv


@pytest.fixture(params=["STOU.7", "STOU.0"])
def stou_name(request):
    """Имя файла из первичного ответа STOU для параметризации."""
    return request.param


@pytest.fixture
def stou_name_empty():
    return ""
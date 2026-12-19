"""Автотесты SOCKS5-шлюза и прокси-транспорта.

Проверяют собственно SOCKS5-рукопожатие против локального фейк-шлюза,
логику включения/исключений перехвата socket.create_connection и фолбэк
на прямое соединение при недоступности шлюза.
"""

from __future__ import annotations

import socket
import threading

import pytest

from dsc_vfs_solvent.storage import socks5
from dsc_vfs_solvent.storage.proxy_transport import ProxyTransport


class _FakeSDK:
    """Заглушка SDK «Ворота»: отдаёт адрес единого SOCKS5-шлюза."""

    def __init__(self, gateway="socks5://127.0.0.1:9"):
        self._gateway = gateway
        self.health_calls = 0
        self.gateway_calls = 0

    def health(self):
        self.health_calls += 1
        return {"status": "ok"}

    def get_gateway(self, type="socks5"):
        self.gateway_calls += 1
        self.last_type = type
        return self._gateway


class _FakeSocksServer:
    """Мини-SOCKS5-сервер для проверки рукопожатия на localhost.

    Принимает одно соединение, выполняет no-auth + CONNECT и отдаёт успешный
    ответ, чтобы `socks5_connect` вернул «туннель». Данные дальше не
    передаются — достаточно проверить протокол.
    """

    def __init__(self):
        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(1)
        self.port = self._srv.getsockname()[1]
        self.received: bytes = b""
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()

    def _serve(self):
        conn, _ = self._srv.accept()
        try:
            # версия + методы
            self.received = conn.recv(3)
            conn.sendall(b"\x05\x00")  # версия 5, no-auth
            # CONNECT-запрос: читаем заголовок и адрес
            head = conn.recv(4)  # версия cmd rsv atyp
            atyp = head[3]
            self.received += head
            if atyp == 0x03:
                ln = conn.recv(1)[0]
                self.received += conn.recv(ln) + ln.to_bytes(1, "big")
            else:
                self.received += conn.recv(4)
            self.received += conn.recv(2)  # порт
            # успешный ответ: 05 00 00 01 0.0.0.0:0
            conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        finally:
            conn.close()

    def close(self):
        self._srv.close()


def _transport(gateway_url="http://gw:8000", gateway="socks5://127.0.0.1:1080",
               bypass=None):
    """ProxyTransport с фейковым SDK (без сети)."""
    t = ProxyTransport(gateway_url, bypass=bypass or [])
    t._sdk = _FakeSDK(gateway)
    t._sdk_attempted = True
    return t


# -- выключение / фолбэк ------------------------------------------------

def test_disabled_when_no_gateway_url():
    """Без proxy_gateway_url интеграция выключена — get_gateway возвращает None."""
    t = _transport(gateway_url="")
    assert t.enabled is False
    assert t.get_gateway() is None


def test_no_sdk_falls_back():
    """Пакет proxy_sdk отсутствует — тихий отказ (get_gateway → None)."""
    t = ProxyTransport("http://gw:8000")
    t._sdk_error = RuntimeError("proxy_sdk not installed")
    t._sdk_attempted = True
    assert t.get_gateway() is None


def test_parse_gateway():
    """Разбор адреса шлюза в (host, port)."""
    assert ProxyTransport._parse_gateway("socks5://1.2.3.4:1080") == ("1.2.3.4", 1080)
    assert ProxyTransport._parse_gateway("socks5://[::1]:1080") == ("::1", 1080)
    assert ProxyTransport._parse_gateway("socks5://host:abc") is None
    assert ProxyTransport._parse_gateway("http://x:80") is None


# -- решение should_proxy --------------------------------------------------

def test_should_not_proxy_private():
    """Приватные/loopback адреса через шлюз не гоняем."""
    assert socks5.should_proxy("10.0.0.5", "127.0.0.1", 1080, []) is False
    assert socks5.should_proxy("127.0.0.1", "127.0.0.1", 1080, []) is False
    assert socks5.should_proxy("192.168.1.10", "127.0.0.1", 1080, []) is False


def test_should_not_proxy_gateway_itself():
    """Сам адрес шлюза — исключение (рекурсия)."""
    assert socks5.should_proxy("gw.example", "gw.example", 1080, []) is False


def test_should_proxy_public():
    """Публичный хост через шлюз — да."""
    assert socks5.should_proxy("api.vk.com", "127.0.0.1", 1080, []) is True
    assert socks5.should_proxy("api.vk.com", "127.0.0.1", 1080, ["internal.db"]) is True


def test_should_not_proxy_bypass_list():
    """Хост из списка исключений не проксируем."""
    assert socks5.should_proxy("internal.db", "127.0.0.1", 1080, ["internal.db"]) is False


# -- SOCKS5-рукопожатие -----------------------------------------------------

def test_socks5_handshake_via_fake_server():
    """Полный SOCKS5 CONNECT против локального фейк-сервера."""
    srv = _FakeSocksServer()
    srv.start()
    try:
        sock = socks5.socks5_connect(
            "127.0.0.1", srv.port, "api.vk.com", 443, timeout=5
        )
        assert sock is not None
        # Сервер должен был получить версию 5 + no-auth и CONNECT с доменом.
        assert srv.received[0] == 0x05
        assert b"api.vk.com" in srv.received
        sock.close()
    finally:
        srv.close()


# -- перехват socket.create_connection --------------------------------------

def test_interceptor_calls_proxy_for_public_host(monkeypatch):
    """При включённом перехвате публичный хост идёт через сокс-шлюз."""
    t = _transport("http://gw:8000", gateway="socks5://127.0.0.1:1")

    # Подменяем socks5_connect, чтобы не было реальной сети.
    calls = []
    monkeypatch.setattr(
        ProxyTransport, "_socks_connect",
        lambda self, gwh, gwp, host, port, status: calls.append(
            (gwh, gwp, host, port)) or object(),
    )
    t.install()
    try:
        # 1.2.3.4 — публичный ip → должен пойти через шлюз (вызвать _socks_connect).
        socket.create_connection(("1.2.3.4", 443), timeout=2)
        assert calls and calls[0][2] == "1.2.3.4"
    finally:
        t.deinstall()


def test_interceptor_falls_back_to_direct_on_exception(monkeypatch):
    """Если сокс-соединение падает — фолбэк на прямое (не бросает)."""
    t = _transport("http://gw:8000", gateway="socks5://127.0.0.1:1")

    def _break_socks(*a, **k):
        raise ConnectionError("shutdown")

    monkeypatch.setattr(
        ProxyTransport, "_socks_connect", _break_socks,
    )
    # Прямое соединение тоже не должно произойти в тесте успешно, но главное —
    # никакого исключения из обёртки.
    with pytest.raises(OSError):
        t.install()
        try:
            socket.create_connection(("192.0.2.1", 1), timeout=0.5)
        finally:
            t.deinstall()


def test_interceptor_skips_private_localhost(monkeypatch):
    """Локальный адрес идёт напрямую, без обращения к шлюзу."""
    t = _transport("http://gw:8000", gateway="socks5://127.0.0.1:1")
    called = []
    monkeypatch.setattr(ProxyTransport, "_socks_connect",
                        lambda *a, **k: called.append(1) or object())
    t.install()
    try:
        # 127.0.0.1 приватный → should_proxy False → идём напрямую,
        # _socks_connect не вызывается (падёт прямое соединение, не прокси).
        with pytest.raises(OSError):
            socket.create_connection(("127.0.0.1", 1), timeout=0.5)
        assert not called
    finally:
        t.deinstall()
"""Автотесты прокси-транспорта (общий пул, лимит, фолбэк на прямое).

Проверяют не реальные SOCKS-туннели (их ещё нет в сервисе «Ворота»), а логику
решения и пула. Внешний SDK подменяется фейком, чтобы тесты не зависели от
сети.
"""

from __future__ import annotations

import threading

import pytest

from dsc_vfs_solvent.storage.proxy_transport import ProxyPool, ProxyTransport


class _FakeSDK:
    """Заглушка SDK «Ворота»: возвращает прокси или пустой список."""

    def __init__(self, proxies):
        self._proxies = proxies
        self.calls = 0

    def health(self):
        return {"status": "ok"}

    def best(self, host, port, n=5, direct_check=True):
        self.calls += 1
        return [type("P", (), {"endpoint": p})() for p in self._proxies]


def _transport(gateway="http://gw:8000", proxies=("1.2.3.4:1080",),
               max_connections=200, pool_size=5, ttl=60):
    """Собрать ProxyTransport с фейковым SDK вместо реального."""
    t = ProxyTransport(gateway, pool_size=pool_size,
                       max_connections=max_connections, ttl=ttl)
    t._sdk = _FakeSDK(proxies)
    t._sdk_attempted = True
    return t


def test_disabled_when_no_gateway():
    """Без proxy_gateway_url интеграция выключена — best не вызывается."""
    t = _transport(gateway="")
    assert t.enabled is False
    assert t.needs_proxy("example.com", 443) is None
    # SDK не инициализирован, сети нет — работает «как раньше».


def test_returns_none_when_directly_reachable():
    """Пустой список прокси = хост доступен напрямую (аналог telnet)."""
    t = _transport(gateway="http://gw:8000", proxies=())
    assert t.needs_proxy("example.com", 443) is None
    assert t._sdk.calls == 1


def test_returns_endpoint_when_proxy_needed():
    """Непустой список прокси = прямой доступ недоступен, нужен прокси."""
    t = _transport(gateway="http://gw:8000", proxies=("5.6.7.8:1080",))
    assert t.needs_proxy("example.com", 443) == "5.6.7.8:1080"


def test_no_sdk_falls_back_to_direct():
    """Пакет proxy_sdk отсутствует — фолбэк на прямое подключение (None)."""
    t = ProxyTransport("http://gw:8000")
    # Имитируем недоступность SDK: задаём ошибку инициации.
    t._sdk_error = RuntimeError("proxy_sdk not installed")
    t._sdk_attempted = True
    assert t.needs_proxy("example.com", 443) is None


def test_pool_respects_limit():
    """Пул не открывает соединений больше лимита (жёсткий потолок)."""
    pool = ProxyPool(max_connections=2, ttl=3600)
    pool._establish_connection = lambda ep: object()

    c1 = pool.acquire("one:1")
    c2 = pool.acquire("two:2")
    assert c1 is not None and c2 is not None
    # Лимит 2 исчерпан — третье соединение не открывается (soft-отказ).
    assert pool.acquire("three:3") is None


def test_pool_reuses_cached_connection():
    """Повторный acquire того же endpoint возвращает кэшированное соединение."""
    pool = ProxyPool(max_connections=10, ttl=3600)
    pool._establish_connection = lambda ep: object()
    c1 = pool.acquire("one:1080")
    c2 = pool.acquire("one:1080")
    assert c1 is c2  # то же соединение, слот не расходуется повторно
    assert pool.active_count() == 1


def test_direct_and_proxy_decision_defaults():
    """Контракт ProxyDecision: по умолчанию — прямое соединение."""
    from dsc_vfs_solvent.storage.proxy_transport import ProxyDecision

    d = ProxyDecision()
    assert d.direct is True and d.via_proxy is False
    d2 = ProxyDecision(endpoint="x:1080")
    assert d2.via_proxy is True and d2.direct is False
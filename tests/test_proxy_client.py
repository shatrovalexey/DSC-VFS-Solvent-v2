"""Автотесты ProxyClient: адрес nginx-прокси для HTTP-хранилищ.

Проверяют приоритет настройка → SDK → фолбэк без прокси, и нормализацию
адреса. Внешний SDK подменяется фейком (без сети).
"""

from __future__ import annotations

from dsc_vfs_solvent.storage.proxy_client import ProxyClient, _normalize_proxy_url


def test_disabled_when_nothing_set():
    """Без настройки и без SDK — прокси нет (прямое подключение)."""
    c = ProxyClient(gateway_url="", nginx_url="")
    assert c.enabled is False
    assert c.get_proxy_url() is None


def test_nginx_url_takes_priority():
    """Явная настройка proxy_nginx_url имеет приоритет над SDK."""
    c = ProxyClient(gateway_url="http://gw:8000", nginx_url="http://127.0.0.1:8080")
    # SDK не задан/недоступен — но nginx_url победит.
    assert c.get_proxy_url() == "http://127.0.0.1:8080"


def test_nginx_short_form_normalized():
    """Адрес host:port нормализуется в http://host:port."""
    assert _normalize_proxy_url("127.0.0.1:8080") == "http://127.0.0.1:8080"


def test_mux_normalized_as_http():
    """mux://host:port (мультиплекс-шлюз как HTTP-прокси) → http://host:port."""
    assert _normalize_proxy_url("mux://127.0.0.1:1081") == "http://127.0.0.1:1081"


def test_socks_not_used_as_http_proxy():
    """socks5:// адрес не пригоден как HTTP-прокси → None."""
    assert _normalize_proxy_url("socks5://127.0.0.1:1080") is None


class _FakeSDK:
    def __init__(self, nginx=None, gateway=None):
        self._nginx = nginx
        self._gateway = gateway

    def health(self):
        return {"status": "ok"}

    def get_nginx_url(self):
        if self._nginx is None:
            raise AttributeError("not supported")
        return self._nginx

    def get_gateway(self, type="socks5"):
        return self._gateway


def test_from_sdk_nginx_url():
    """SDK отдаёт nginx-прокси через get_nginx_url()."""
    sdk = _FakeSDK(nginx="http://ngx:9000")
    c = ProxyClient(gateway_url="http://gw:8000", sdk=sdk)
    assert c.get_proxy_url() == "http://ngx:9000"


def test_from_sdk_gateway_mutex():
    """Если get_nginx_url нет — пробуем get_gateway(type=mutex) как HTTP-прокси."""
    sdk = _FakeSDK(nginx=None, gateway="mux://127.0.0.1:1081")
    c = ProxyClient(gateway_url="http://gw:8000", sdk=sdk)
    assert c.get_proxy_url() == "http://127.0.0.1:1081"


def test_fallback_when_sdk_unavailable():
    """SDK есть, но не отдаёт адрес — фолбэк на прямое (None)."""
    sdk = _FakeSDK(nginx=None, gateway=None)
    c = ProxyClient(gateway_url="http://gw:8000", sdk=sdk)
    assert c.get_proxy_url() is None
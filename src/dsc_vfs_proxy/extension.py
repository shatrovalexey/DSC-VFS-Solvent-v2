"""Регистрация плугина proxy в реестр хуков ядра.

Плугин `dsc_vfs_proxy` подключает к ядру DSC-VFS прокси-механику «Ворот»:

  * HTTP-хук (`http_open`) — открывает HTTP-запрос через HTTP(S)-прокси
    (адрес из `ProxyClient`/SDK) или напрямую;
  * SOCKS5-транспорт — по желанию перехватывает `socket.create_connection`,
    протягивая недоступные напрямую хосты через шлюз «Ворот».

Подключается только при установке плугина (extra "proxy") и вызове
`register(hooks, settings)`. Без него ядро работает без плугина.
"""

from __future__ import annotations

import urllib.request

from dsc_vfs_proxy.proxy_client import ProxyClient
from dsc_vfs_proxy.transport import ProxyTransport


class ProxyExtension:
    """Плугин proxy: регистрирует HTTP-хук и (опционально) SOCKS5-транспорт."""

    def __init__(self, settings) -> None:
        self.settings = settings
        self.client = ProxyClient(
            gateway_url=getattr(settings, "proxy_gateway_url", "") or "",
            nginx_url=getattr(settings, "proxy_nginx_url", "") or "",
        )
        self.transport = None

    def register(self, hooks) -> None:
        """Внедрить хук `http_open` в реестр ядра."""
        hooks.set_http_open(self._http_open)

    def _http_open(self, request, timeout=None, proxy_url="", **kwargs):
        """Открыть HTTP-запрос через прокси (адрес из настроек/SDK) или прямо."""
        target = self.client.nginx_url or proxy_url or self.client.get_proxy_url()
        if target:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": target, "https": target})
            )
            return opener.open(request, timeout=timeout)
        return urllib.request.urlopen(request, timeout=timeout)

    # -- SOCKS5-транспорт (опционально) ---------------------------------

    def enable_socks5(self) -> ProxyTransport:
        """Включить перехват SOCKS5-шлюза (если задан proxy_gateway_url).

        Создаёт и возвращает общий ProxyTransport, перехватывающий
        `socket.create_connection` для недоступных напрямую хостов.
        """
        if self.transport is None:
            settings = self.settings
            bypass = _split_bypass(getattr(settings, "proxy_bypass", "") or "")
            self.transport = ProxyTransport(
                gateway_url=getattr(settings, "proxy_gateway_url", "") or "",
                max_connections=getattr(settings, "proxy_max_connections", 200),
                ttl=getattr(settings, "proxy_connect_ttl", 60),
                bypass=bypass,
                mode=getattr(settings, "proxy_mode", "socks5") or "socks5",
            )
            self.transport.install()
        return self.transport


def _split_bypass(value: str) -> list[str]:
    return [p.strip() for p in value.split(",") if p and p.strip()]


__all__ = ["ProxyExtension"]
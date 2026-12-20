"""Адрес HTTP(S)-прокси (nginx-слой) для доступа к HTTP-хранилищам.

Тонкая обёртка: не реализует прокси-логику (она в проекте proxy и его SDK),
а только даёт клиенту адрес прокси-nginx, который УЖЕ настроен прокси-слоем.
Используется HTTP-драйверами (VK/WebDAV/S3) через `urllib` ProxyHandler.

Порядок получения адреса (приоритет):
1. явная настройка `proxy_nginx_url` (если задана);
2. адрес из SDK «Ворот», если SDK умеет его отдавать (try/except, тихо);
3. иначе — `None` (прокси недоступен/не задан) → драйвер подключается напрямую.

Ключевой принцип: всё, что про выбор/маршрутизацию прокси, живёт в проекте
proxy. Здесь лишь адрес, который уже настроен там — и фолбэк на прямое при
его отсутствии, чтобы DSC-VFS работал без прокси.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from dsc_vfs_solvent.log import get_logger

if TYPE_CHECKING:
    from proxy_sdk import ProxySDK


log = get_logger(__name__)


class ProxyClient:
    """Даёт адрес HTTP(S)-прокси (nginx) для HTTP-хранилищ.

    Не выбирает/не маршрутизирует прокси — только отдаёт адрес из настройки
    или от SDK «Ворот» (если SDK умеет), с фолбэком на прямое подключение.
    """

    def __init__(
        self,
        gateway_url: str,
        nginx_url: str = "",
        sdk: ProxySDK | None = None,
    ) -> None:
        self.gateway_url = (gateway_url or "").strip()
        self.nginx_url = (nginx_url or "").strip()
        self._sdk = sdk
        self._sdk_attempted = sdk is not None

    @property
    def enabled(self) -> bool:
        """Прокси-слой доступен (задан явно или через SDK)."""
        return bool(self.nginx_url) or bool(self.gateway_url)

    def get_proxy_url(self) -> str | None:
        """Вернуть адрес HTTP(S)-прокси (nginx://host:port) или None.

        Приоритет: явная настройка `proxy_nginx_url`, затем SDK (если умеет),
        иначе `None` (прямое подключение). Никогда не бросает исключений.
        """
        if self.nginx_url:
            return self.nginx_url
        sdk = self._get_sdk()
        if sdk is None:
            return None
        try:
            # Некоторые версии SDK отдают адрес nginx-прокси отдельным методом.
            if hasattr(sdk, "get_nginx_url"):
                raw = sdk.get_nginx_url()
                if raw:
                    return _normalize_proxy_url(raw)
        except Exception as exc:  # noqa: BLE001
            log.warning("Не удалось получить адрес nginx-прокси из SDK: %s", exc)
        # Также пробуем get_gateway(type="mutex") как адрес проходящего прокси.
        try:
            if hasattr(sdk, "get_gateway"):
                gw = sdk.get_gateway(type="mutex")
                if gw:
                    return _normalize_proxy_url(gw)
        except Exception as exc:  # noqa: BLE001
            log.warning("get_gateway(type=mutex) не дал адрес прокси: %s", exc)
        return None

    def _get_sdk(self) -> ProxySDK | None:
        """Лениво собрать SDK (один раз) из gateway_url, если ещё не готов."""
        if not self.gateway_url:
            return None
        if self._sdk is None and not self._sdk_attempted:
            self._sdk_attempted = True
            try:
                from proxy_sdk import ProxySDK

                self._sdk = ProxySDK(self.gateway_url)
                self._sdk.health()
            except Exception as exc:  # noqa: BLE001
                log.warning("Прокси-сервис «Ворота» недоступен: %s", exc)
                self._sdk = None
        return self._sdk


def _normalize_proxy_url(raw: str) -> str | None:
    """Привести адрес к http(s)://host:port для urllib ProxyHandler.

    Принимает `http://host:port`, `https://host:port`, `host:port`, а также
    `mux://host:port` (мультиплекс-шлюз = HTTP-прокси). Возвращает None, если
    это не HTTP(S)-адрес.
    """
    if isinstance(raw, dict):
        raw = raw.get("endpoint") or raw.get("url") or ""
    s = str(raw or "").strip()
    if "://" in s:
        scheme, _, rest = s.partition("://")
        scheme = scheme.lower()
        if scheme in ("mux", "mutex"):
            # Мультиплекс-шлюз выступает как HTTP-прокси для urllib.
            return f"http://{rest}"
        if scheme not in ("http", "https"):
            return None
        return f"{scheme}://{rest}"
    if not s or ":" not in s:
        return None
    return f"http://{s}"


__all__ = ["ProxyClient", "_normalize_proxy_url"]
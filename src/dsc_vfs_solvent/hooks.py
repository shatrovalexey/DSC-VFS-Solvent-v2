"""Реестр точек расширения ядра (без прокси-логики).

Ядро DSC-VFS не знает о сервисе proxy: HTTP-открытие и сетевые соединения
идут через хуки этого реестра, а конкретную реализацию подключает внешний
плугин (например, `dsc_vfs_proxy`), если он установлен. Без плугина хуки
работают «в лоб»: обычный `urlopen` и прямое создание сокета.

Точки расширения:
  * `http_open(request, timeout=None, **kw)` — открыть HTTP-запрос.
    Дефолт — `urllib.request.urlopen` (без прокси). Плугин может обернуть
    через `ProxyHandler`/SDK «Ворот».
"""

from __future__ import annotations

import urllib.error
import urllib.request

__all__ = ["ExtensionRegistry", "hooks"]


class ExtensionRegistry:
    """Пустой реестр хуков по умолчанию (всё — прямое подключение).

    `register(plugin)` вызывает плугин, который подменяет хуки своими
    реализациями (например, включает HTTP-прокси или SOCKS5-транспорт).
    Регистрация идемпотентна и безопасна для повторных вызовов.
    """

    def __init__(self) -> None:
        self._http_open = None

    def http_open(self, request, timeout=None, proxy_url="", **kwargs):
        """Открыть HTTP-запрос.

        По умолчанию (без плугина) воспроизводит прежнее поведение ядра: при
        заданном `proxy_url` идёт через `ProxyHandler`, иначе — напрямую
        `urlopen`. Плугин может заменить `http_open`, чтобы направить запросы
        через HTTP-прокси/SDK «Ворот»; аргументы совместимы с `urlopen`.
        """
        if self._http_open is not None:
            return self._http_open(request, timeout=timeout, proxy_url=proxy_url, **kwargs)
        if proxy_url:
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
            )
            return opener.open(request, timeout=timeout)
        return urllib.request.urlopen(request, timeout=timeout)

    def register(self, plugin) -> None:
        """Дать плугину возможность заменить хуки на свои реализации.

        `plugin` — объект с методом `setup(registry)` (атрибут "handler"),
        как ожидается от entry-point плугина. Плугин вызывает
        `registry.set_http_open(callable)` при настройке.
        """
        setup = getattr(plugin, "setup", None)
        if callable(setup):
            setup(self)

    def set_http_open(self, fn) -> None:
        """Заменить реализацию `http_open` на переданный вызываемый."""
        self._http_open = fn


# Глобальный экземпляр реестра (один на процесс).
hooks = ExtensionRegistry()
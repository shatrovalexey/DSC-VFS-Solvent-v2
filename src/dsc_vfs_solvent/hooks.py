"""Реестр точек расширения ядра.

Ядро DSC-VFS не знает о конкретных внешних расширениях: HTTP-открытие
идёт через хук этого реестра, а конкретную реализацию подключает внешний
плугин (см. `settings.extension` и `_bootstrap_extension` в api/deps.py),
если он указан и установлен. Без плугина хуки работают «в лоб»: прямое
открытие HTTP через `urllib`.

Точки расширения:
  * `http_open(request, timeout=None, **kw)` — открыть HTTP-запрос.
    Дефолт — `urllib.request.urlopen` (прямое подключение). Плугин может
    заменить его своим транспортом (прокси, канал и т.п.).
"""

from __future__ import annotations

import urllib.error
import urllib.request

__all__ = ["ExtensionRegistry", "hooks"]


class ExtensionRegistry:
    """Пустой реестр хуков по умолчанию (всё — прямое подключение).

    `register(plugin)` вызывает плугин, который подменяет хуки своими
    реализациями (например, включает собственный HTTP-транспорт).
    Регистрация идемпотентна и безопасна для повторных вызовов.
    """

    def __init__(self) -> None:
        self._http_open = None

    def http_open(self, request, timeout=None, **kwargs):
        """Открыть HTTP-запрос.

        По умолчанию (без плугина) — напрямую `urllib.request.urlopen`.
        Плугин может заменить `http_open`, чтобы направить запросы через
        свой транспорт; аргументы совместимы с `urlopen` и не несут
        специфичных для конкретного плугина параметров (плугин берёт
        адрес/параметры из своих настроек).
        """
        if self._http_open is not None:
            return self._http_open(request, timeout=timeout, **kwargs)
        return urllib.request.urlopen(request, timeout=timeout)

    def register(self, plugin) -> None:
        """Дать плугину возможность заменить хуки на свои реализации.

        `plugin` — объект с методом `setup(registry)`, как ожидается от
        entry-point плугина. Плугин вызывает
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
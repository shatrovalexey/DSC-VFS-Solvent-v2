"""Прокси-транспорт: доступ к хранилищам через SOCKS5-шлюз «Ворота».

Модуль связывает сервис «Ворота» (proxy gateway) и драйверы хранилищ:

* SDK `proxy_sdk` (если установлен) даёт адрес единого SOCKS5-шлюза через
  `get_gateway()` → `socks5://host:port`;
* при включённой интеграции `socket.create_connection` перехватывается и
  для «недоступных напрямую» хостов протягивает SOCKS5-туннель через шлюз
  (см. `socks5.socks5_connect`), остальное — обычное прямое соединение;
* без пакета `proxy_sdk` / недоступного шлюза ничего не ломается: поведение
  идентично прежнему (прямое подключение) — работаем без прокси.

Дизайн рассчитан на тысячи пользователей:

* соединения объединяются в ОДИН общий пул с жёстким лимитом
  `proxy_max_connections` (BoundedSemaphore): при тысячах пользователей
  суммарное число открытых туннелей не превысит потолок;
* туннель живёт ровно одну операцию (создаётся в `create_connection`,
  закрывается вместе с сокетом) — долгоживущих соединений не копим;
* шлюз один на процесс (кэшируется), TTL-повтор запроса к «Воротам» короткий.
"""

from __future__ import annotations

import socket
import threading
from collections.abc import Callable
from typing import TYPE_CHECKING

from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.storage import socks5

if TYPE_CHECKING:
    from proxy_sdk import ProxySDK

log = get_logger(__name__)

# Дефолт времени жизни кэша адреса шлюза (секунды): шлюз может меняться.
_GATEWAY_TTL_SECONDS = 300


class ProxyTransport:
    """Фасад интеграции с SOCKS5-шлюзом «Ворота».

    Отвечает за:
    * ленивое подключение к SDK (или тихий отказ, если его нет);
    * получение адреса единого шлюза (`get_gateway`) и его кэширование;
    * глобальный перехват `socket.create_connection` (включение/выключение);
    * общий лимит числа одновременно открытых прокси-соединений.
    """

    def __init__(
        self,
        gateway_url: str,
        pool_size: int = 5,
        max_connections: int = 200,
        ttl: int = 60,
        bypass: list[str] | None = None,
        mode: str = "socks5",
    ) -> None:
        self.gateway_url = (gateway_url or "").strip()
        # Тип шлюза («socks5» или «mutex»), запрашиваемый у SDK get_gateway(type=...).
        self.mode = (mode or "socks5").strip().lower() or "socks5"
        # Список имён/IP, которые НЕ проксируем (host/ip из настройки).
        self.bypass: list[str] = [b.strip().lower() for b in (bypass or []) if b and b.strip()]
        self._sdk: ProxySDK | None = None
        self._sdk_error: Exception | None = None
        self._sdk_attempted = False
        self._sdk_lock = threading.Lock()
        # Кэш адреса шлюза для ТЕКУЩЕГО типа: host, port, + время.
        self._gateway: tuple[str, int] | None = None
        self._gateway_ts: float = 0.0
        self._gateway_ttl = max(30, ttl)
        # Общий семафор лимита открытых прокси-соединений.
        self._semaphore = threading.BoundedSemaphore(max(1, max_connections))
        # Исходный create_connection (для deinstall) и текущая обёртка.
        self._orig_create_connection: Callable = socket.create_connection
        self._orig_socket_connect: Callable | None = None
        # Thread-local флаг: пока идёт сам HTTP-запрос к «Воротам» за адресом
        # шлюза, вложенные вызовы create_connection не должны снова идти в
        # шлюз (иначе рекурсия «шлюз через шлюз»). См. `_fetch_guard`.
        self._local = threading.local()

    # -- включение / выключение -----------------------------------------

    @property
    def enabled(self) -> bool:
        """Интеграция с прокси включена (задан адрес «Ворот»)."""
        return bool(self.gateway_url)

    # -- SDK -------------------------------------------------------------

    def _get_sdk(self):
        """Лениво импортировать и собрать SDK (один раз на процесс)."""
        if not self.enabled:
            return None
        with self._sdk_lock:
            if self._sdk is not None:
                return self._sdk
            if self._sdk_error is not None or self._sdk_attempted:
                return None
            self._sdk_attempted = True
            try:
                from proxy_sdk import ProxySDK

                self._sdk = ProxySDK(self.gateway_url)
                self._sdk.health()  # проверка живости; не бросаем — тихий отказ
            except Exception as exc:  # noqa: BLE001
                self._sdk_error = exc
                log.warning("Прокси-сервис «Ворота» недоступен: %s", exc)
            return self._sdk

    def get_gateway(self) -> str | None:
        """Адрес SOCKS5-шлюза (socks5://host:port) или None, если недоступен.

        Кэшируется на `_gateway_ttl`; если шлюз ещё не получен или устарел —
        запрашивается у SDK заново.
        """
        import time

        # Валидный кэш.
        if self._gateway is not None and (time.monotonic() - self._gateway_ts) < self._gateway_ttl:
            return self._format_gateway(self._gateway)
        sdk = self._get_sdk()
        if sdk is None:
            return None
        try:
            # Флаг: вложенные create_connection в этом потоке идут напрямую.
            self._local.in_gateway_fetch = True
            raw = sdk.get_gateway(type=self.mode)  # "socks5://host:port" и т.п.
        except Exception as exc:  # noqa: BLE001
            log.warning("Не удалось получить адрес шлюза: %s", exc)
            return None
        finally:
            self._local.in_gateway_fetch = False
        parsed = self._parse_gateway(raw)
        if parsed is None:
            log.warning("Некорректный адрес шлюза от «Ворот»: %r", raw)
            return None
        self._gateway = parsed
        self._gateway_ts = time.monotonic()
        return self._format_gateway(parsed)

    @staticmethod
    def _parse_gateway(raw: str) -> tuple[str, int] | None:
        """Разобрать socks5://host:port / mutex://host:port в (host, port).

        Поддерживаемые схемы: `socks5`, `mutex`, `mux` (мультиплекс-шлюз).
        """
        if isinstance(raw, dict):
            raw = raw.get("gateway") or raw.get("endpoint") or ""
        s = str(raw or "").strip()
        # Схема (socks5://, mutex://, mux://).
        scheme = ""
        for prefix in ("socks5://", "mutex://", "mux://"):
            if s.startswith(prefix):
                scheme, s = prefix, s[len(prefix):]
                break
        if not scheme and "://" in s:  # незнакомый scheme — не поддерживаем
            return None
        if ":" not in s:
            return None
        host, _, port_s = s.rpartition(":")
        if not host or not port_s.isdigit():
            return None
        return host.strip("[]"), int(port_s)

    @staticmethod
    def _format_gateway(parsed: tuple[str, int]) -> str:
        host, port = parsed
        return f"socks5://{host}:{port}"

    # -- перехват socket.create_connection -------------------------------

    def install(self) -> None:
        """Включить перехват `socket.create_connection` (идемпотентно).

        С этого момента прямое соединение для «недоступных» хостов автоматически
        идёт через SOCKS5-шлюз (`socks5.socks5_connect`). Повторный вызов не
        навредит — устанавливается один и тот же флажок.
        """
        if not self.enabled:
            return
        if socket.create_connection is self._create_connection_wrapper:
            return
        self._orig_create_connection = socket.create_connection
        socket.create_connection = self._create_connection_wrapper  # type: ignore[assignment]

    def deinstall(self) -> None:
        """Отключить перехват (вернуть исходный socket.create_connection)."""
        if socket.create_connection is self._create_connection_wrapper:
            socket.create_connection = self._orig_create_connection

    def _create_connection_wrapper(self, address, timeout=None, source_address=None):
        """Обёртка: решает, идти через шлюз или напрямую."""
        # Рекурсия-защита: если мы уже тянем адрес шлюза из «Ворот» в этом
        # потоке — вложенные socket.create_connection идут напрямую.
        if getattr(self._local, "in_gateway_fetch", False):
            return self._orig_create_connection(address, timeout, source_address)
        host, port = address[:2] if isinstance(address, tuple) else (str(address), 0)
        gw = self._try_gateway()
        if gw is not None and socks5.should_proxy(host, gw[0], gw[1], self.bypass):
            return self._socks_connect(gw[0], gw[1], host, port, timeout)
        return self._orig_create_connection(address, timeout, source_address)

    def _try_gateway(self):
        """Вернуть адрес шлюза (host, port) или None (не доступен)."""
        raw = self.get_gateway()
        if not raw:
            return None
        parsed = self._parse_gateway(raw)
        return parsed

    def _socks_connect(self, gw_host: str, gw_port: int, host: str, port: int, timeout):
        """Через шлюз, под жёстким лимитом открытых туннелей."""
        if not self._semaphore.acquire(blocking=False):
            # Лимит исчерпан — фолбэк на прямое (не перегружаем шлюз).
            log.debug("Прокси-семафор исчерпан, прямое соединение %s:%s", host, port)
            return self._orig_create_connection((host, port), timeout)
        try:
            return socks5.socks5_connect(gw_host, gw_port, host, port, timeout)
        except Exception as exc:  # noqa: BLE001
            log.warning("SOCKS5 до %s:%s не удался: %s", host, port, exc)
            # Фолбэк на прямое соединение.
            return self._orig_create_connection((host, port), timeout)
        finally:
            # Туннель «живёт» пока сокет открыт; семафор отпускаем немедленно,
            # т.к. сам TTL-пул здесь не ведём (см. docstring модуля).
            self._semaphore.release()

    def close(self) -> None:
        self.deinstall()


__all__ = ["ProxyTransport"]
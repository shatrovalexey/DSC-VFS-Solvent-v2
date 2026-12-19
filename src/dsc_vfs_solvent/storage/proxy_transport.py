"""Прокси-транспорт: доступ к хранилищам через сервис «Ворота» (proxy gateway).

Модуль отвечает за выбор способа подключения к хранилищу и (в перспективе)
за реальный прокси-доступ через SOCKS5. Дизайн рассчитан на тысячи
пользователей:

* кэш прокси-соединений — ОБЩИЙ для всех пользователей (один прокси-endpoint
  обслуживает многих; разделять эти соединения по пользователю значило бы
  заводить дубликаты туннелей и жечь дескрипторы);

* жёсткий потолок `proxy_max_connections` на число одновременно открытых
  прокси-соединений по всему приложению;

* короткий TTL прокси-соединения: прокси протухают быстрее прямых хостов,
  поэтому долго держать туннели смысла нет.

Подключение к внешнему SDK — отложенное (lazy) и обёрнутое в try/except:
пакет `proxy_sdk` не обязателен, а сервис «Ворот» может быть недоступен.
В любом из этих случаев вызывающий получает «прокси недоступен, продолжай
работать как раньше» (фолбэк на прямое подключение).

Статус: модуль предоставляет выбор решения (прямо / через прокси) и
общий пул прокси-соединений. Собственно установление SOCKS-туннеля
(`_establish_connection`) будет заполнено, когда в сервисе «Ворота» появится
прокси-прослойка; пока метод поднимает `NotImplementedError` — при выключенной
интеграции (пустой `proxy_gateway_url`) он не вызывается.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from dsc_vfs_solvent.log import get_logger

if TYPE_CHECKING:
    from proxy_sdk import ProxySDK

log = get_logger(__name__)


@dataclass
class ProxyConnection:
    """Одно живое прокси-соединение к endpoint'у «Ворот»."""

    endpoint: str
    # Значение, отданное прослойкой (устанавливается `_establish_connection`).
    transport: object = None
    created: float = field(default_factory=time.monotonic)
    # Независимо от TTL: если кэш закроет соединение, внутренний семафор
    # уменьшается здесь.
    _released: bool = field(default=False, init=False, repr=False)

    def release(self) -> None:
        """Пометить соединение освобождённым (чтобы счётчик пула уменьшился)."""
        self._released = True


class ProxyPool:
    """Общий (на всё приложение) пул прокси-соединений с лимитом.

    Лимит `proxy_max_connections` — это жёсткий потолок числа одновременно
    живых прокси-соединений. Он нужен, чтобы при тысячах пользователей
    суммарный счётчик открытых дескрипторов (каждый туннель = минимум один
    fd, а в реальности ещё и fd к самому прокси) не вышел за `RLIMIT_NOFILE`.

    `_semaphore` контролирует число выдаваемых соединений: если лимит исчерпан,
    `acquire()` возвращает `None` и вызывающий подключается напрямую (то есть
    прокси используется, только пока позволяет пропускная способность).
    """

    def __init__(
        self,
        max_connections: int,
        ttl: int,
    ) -> None:
        self.max_connections = max(1, max_connections)
        self.ttl = max(1, ttl)
        self._semaphore = threading.BoundedSemaphore(self.max_connections)
        self._lock = threading.Lock()
        self._active: dict[str, list[ProxyConnection]] = {}

    def acquire(self, endpoint: str) -> ProxyConnection | None:
        """Взять (или создать) прокси-соединение под лимитом.

        Возвращает `None`, если лимит не позволяет открыть ещё одно.
        Соединение кэшируется по endpoint и переиспользуется до истечения TTL.
        """
        # Пытаемся вернуть живое кэшированное соединение, не тратя слот.
        held = None
        with self._lock:
            bucket = self._active.get(endpoint)
            if bucket:
                conn = bucket[0]
                if time.monotonic() - conn.created <= self.ttl:
                    held = conn
        if held is not None:
            return held

        # Нужно новое соединение — занимаем слот, если есть свободный.
        if not self._semaphore.acquire(blocking=False):
            return None
        try:
            conn = self._new_connection(endpoint)
        except Exception:
            self._semaphore.release()
            raise
        with self._lock:
            self._active.setdefault(endpoint, []).append(conn)
        return conn

    def _new_connection(self, endpoint: str) -> ProxyConnection:
        conn = ProxyConnection(endpoint=endpoint)
        conn.transport = self._establish_connection(endpoint)
        return conn

    def _establish_connection(self, endpoint: str) -> object:
        """Установить прокси-соединение к endpoint (реальный туннель).

        Заглушка: будет заполнена, когда в сервисе «Ворота» появится
        SOCKS-прослойка и SDK сможет отдать готовый туннель. Сейчас модуль
        доставляет решение о прокси, а не само соединение.
        """
        raise NotImplementedError(
            "Прокси-доступ ещё не реализован: ожидается прослойка "
            "SOCKS5 в сервисе «Ворота»"
        )

    def close(self) -> None:
        """Закрыть все прокси-соединения и сбросить счётчики."""
        with self._lock:
            for conns in self._active.values():
                for conn in conns:
                    if not conn._released:
                        try:
                            self._close_transport(conn.transport)
                        except Exception as exc:  # noqa: BLE001
                            log.debug("Закрытие прокси-соединения %s: %s",
                                      conn.endpoint, exc)
                        conn._released = True
                        self._semaphore.release()
            self._active.clear()

    def _close_transport(self, transport: object) -> None:
        if transport is not None and hasattr(transport, "close"):
            transport.close()

    def active_count(self) -> int:
        """Число открытых прокси-соединений (для диагностики/логов)."""
        with self._lock:
            return sum(len(v) for v in self._active.values())


class ProxyTransport:
    """Фасад для выбора способа доступа к хранилищу.

    Инкапсулирует: отложенный импорт и проверку живости SDK «Ворот», разбиение
    результата `best()` на «доступен напрямую» (пустой список) / «через
    прокси» (непустой), и общий пул прокси-соединений. Вызывается из
    `base.prepare()`/`driver_cache` вместе с фабрикой драйверов.
    """

    def __init__(
        self,
        gateway_url: str,
        pool_size: int = 5,
        max_connections: int = 200,
        ttl: int = 60,
    ) -> None:
        self.gateway_url = (gateway_url or "").strip()
        self.pool_size = max(1, pool_size)
        self.pool = ProxyPool(max_connections=max_connections, ttl=ttl)
        self._sdk: ProxySDK | None = None
        self._sdk_error: Exception | None = None
        self._sdk_attempted = False
        self._sdk_lock = threading.Lock()

    @property
    def enabled(self) -> bool:
        """Интеграция с прокси включена (задан адрес «Ворот»)."""
        return bool(self.gateway_url)

    def _get_sdk(self):
        """Лениво импортировать и создать SDK (один раз на процесс)."""
        if not self.enabled:
            return None
        with self._sdk_lock:
            if self._sdk is None and self._sdk_error is None and not self._sdk_attempted:
                self._sdk_attempted = True
                try:
                    from proxy_sdk import ProxySDK

                    self._sdk = ProxySDK(self.gateway_url)
                    self._sdk.health()  # проверка живости — не бросаем при отказе ниже
                except Exception as exc:  # noqa: BLE001
                    self._sdk_error = exc
                    log.warning("Прокси-сервис «Ворота» недоступен: %s", exc)
            return self._sdk

    def needs_proxy(self, host: str, port: int) -> str | None:
        """Выбрать способ доступа к host:port.

        Возвращает endpoint прокси, если он нужен (прямой доступ недоступен),
        либо `None`, если:
          * интеграция выключена (задайте proxy_gateway_url),
          * SDK/сервис недоступен,
          * хост доступен напрямую (SDK вернул пустой список прокси, аналог
            `telnet host port`).

        При недоступности «Ворот» не бросаем ошибку — возвращаем `None`,
        вызывающий подключается напрямую (фолбэк на работу без прокси).
        """
        sdk = self._get_sdk()
        if sdk is None:
            return None
        try:
            proxies = sdk.best(
                host, port, n=self.pool_size, direct_check=True
            )
        except Exception as exc:  # noqa: BLE001
            # Сервис жив, но не вернул прокси (нет оценок) либо сетевой сбой.
            log.warning("best(%s:%s) не вернул прокси: %s", host, port, exc)
            return None
        if not proxies:
            # Пустой список = хост доступен напрямую. Подключаемся как раньше.
            return None
        return proxies[0].endpoint

    def acquire(self, endpoint: str) -> ProxyConnection | None:
        """Взять прокси-соединение для endpoint (под лимитом пула)."""
        return self.pool.acquire(endpoint)

    def close(self) -> None:
        self.pool.close()


@dataclass
class ProxyDecision:
    """Результат решения: подключаться прямо или через прокси.

    Инстанс не обязателен сейчас (прослойка не готова), но задаёт контракт
    для будущего: `endpoint` непуст → реальный туннель через `ProxyTransport`.
    """

    endpoint: str | None = None

    @property
    def direct(self) -> bool:
        """Прямое соединение — когда прокси не выбран."""
        return not self.endpoint

    @property
    def via_proxy(self) -> bool:
        return bool(self.endpoint)


__all__ = [
    "ProxyConnection",
    "ProxyDecision",
    "ProxyPool",
    "ProxyTransport",
]
"""Потокобезопасный кэш соединений (драйверов) хранилищ.

Отдельный модуль (SRP): отвечает только за переиспользование авторизованных
соединений к внешним хранилищам и управление их жизненным циклом (TTL,
закрытие при сбое). Логика хранения/скачивания файлов сосредоточена в
`StorageManager`, которому кэш внедряется извне.
"""

from __future__ import annotations

import threading
import time

from dsc_vfs_solvent.models import Account
from dsc_vfs_solvent.storage.base import StorageDriver

# Время жизни кэшированного соединения драйвера (секунды). Драйвер
# переиспользуется между операциями; по истечении TTL соединение закрывается
# и пересоздаётся при следующем обращении.
DRIVER_TTL_SECONDS = 300


class DriverCache:
    """Потокобезопасный кэш авторизованных драйверов хранилищ.

    Живёт на уровне приложения (в `app_state`) и переиспользует соединения
    между отдельными операциями с файлами, не переподключаясь к каждому
    хранилищу заново. Драйвер для каждого аккаунта создаётся один раз и
    держится до истечения TTL или сбоя.

    `get(account)` возвращает (драйвер, блокировка) для аккаунта.
    `drop(account_id)` закрывает и выбрасывает сломанный драйвер — при
    следующем `get` он будет создан заново.
    `close()` закрывает все оставшиеся соединения.
    """

    def __init__(
        self, driver_factory, ttl: int = DRIVER_TTL_SECONDS
    ) -> None:
        self._driver_factory = driver_factory
        self._ttl = ttl
        self._drivers: dict[int, tuple[StorageDriver, float]] = {}
        self._locks: dict[int, threading.Lock] = {}
        self._create_lock = threading.Lock()

    def _evict_expired(self) -> None:
        """Закрыть соединения, у которых истёк TTL.

        Драйвер закрывается, только если его блокировка сейчас не занята
        (иначе один поток мог бы закрыть соединение, пока другой его
        использует). Протухший, но используемый драйвер эвиктируется позднее,
        после освобождения.
        """
        now = time.monotonic()
        for acc_id, (_, ts) in list(self._drivers.items()):
            if now <= ts:
                continue
            lock = self._locks.get(acc_id)
            if lock is None or not lock.acquire(blocking=False):
                # Драйвер сейчас используется — пока не трогаем.
                continue
            try:
                driver = self._drivers.pop(acc_id, None)
                if driver is not None:
                    self._locks.pop(acc_id, None)
                    try:
                        driver[0].finish()
                    except Exception:  # noqa: BLE001
                        pass
            finally:
                lock.release()

    def get(self, account: Account) -> tuple[StorageDriver, threading.Lock]:
        with self._create_lock:
            self._evict_expired()
            entry = self._drivers.get(account.id)
            if entry is None:
                driver = self._driver_factory(account).prepare()
                self._drivers[account.id] = (
                    driver,
                    time.monotonic() + self._ttl,
                )
                self._locks[account.id] = threading.Lock()
            return self._drivers[account.id][0], self._locks[account.id]

    def drop(self, account_id: int) -> None:
        """Закрыть и удалить драйвер аккаунта после сбоя."""
        with self._create_lock:
            entry = self._drivers.pop(account_id, None)
            self._locks.pop(account_id, None)
        if entry is not None:
            try:
                entry[0].finish()
            except Exception:  # noqa: BLE001
                pass

    def close(self) -> None:
        for entry in self._drivers.values():
            try:
                entry[0].finish()
            except Exception:  # noqa: BLE001
                pass
        self._drivers.clear()
        self._locks.clear()
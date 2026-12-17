"""Простое ограничение частоты запросов (rate limiting) для критичных эндпоинтов.

Реализация — in-memory счётчик с фиксированным окном (без внешних
зависимостей). Используется для защиты эндпоинтов аутентификации
(login, register, forgot-password) от brute-force и перебора.

Ограничение: статистика живёт в памяти одного процесса, поэтому
подходит для однопроцессного запуска (стандартный режим приложения).
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict


class RateLimiter:
    """Ограничитель частоты запросов: не более `limit` событий за `window` секунд.

    Ключом выступает комбинация «имя правил + значение ключа» (например,
    "login:127.0.0.1"). Устаревшие отсчёты из окна периодически подчищаются,
    чтобы словарь не рос бесконечно.
    """

    def __init__(self, limit: int = 20, window: int = 60) -> None:
        self.limit = limit
        self.window = window
        self._buckets: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Проверить, пропускать ли событие с ключом `key`.

        Возвращает True, если событие допустимо (в окно помещается),
        False — если лимит исчерпан. Пропущенное событие регистрируется.
        """
        now = time.monotonic()
        with self._lock:
            self._prune(key, now)
            bucket = self._buckets[key]
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True

    def _prune(self, key: str, now: float) -> None:
        """Удалить отсчёты старше скользящего окна для ключа."""
        cutoff = now - self.window
        bucket = self._buckets[key]
        # Список отсортирован по времени добавления — чистим от начала.
        while bucket and bucket[0] <= cutoff:
            bucket.pop(0)
        if not self._buckets[key]:
            del self._buckets[key]

    def reset(self, key: str) -> None:
        """Сбросить счётчик для ключа (например, после успешного входа)."""
        with self._lock:
            self._buckets.pop(key, None)
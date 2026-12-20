"""Фоновый проверщик доступности аккаунтов хранилищ.

Периодически пересматривает аккаунты, требующие повторной проверки
(`list_accounts_needing_probe`), и пробует реально подключиться к тем,
чей пароль удаётся расшифровать (ключ пользователя доступен в keyring).

Что важно:

* Метка доступности `available` в БД обновляется фоном, но **только для
  аккаунтов, чей `user_key` сейчас доступен** (активные/недавно логинившиеся
  пользователи). Для остальных расшифровать пароль нечем — их статус не
  трогаем (останется прежним). Полноценный обход всех пользователей без
  клиентского ключа невозможен (см. crypto: пароли аккаунтов зашифрованы
  `user_key`, который не хранится в БД).
* `probe_account(db, settings, service, account)` — отдельная функция,
  переиспользуемая и из эндпоинта «Проверить/перепроверить» (там ключ есть
  всегда), и из фонового цикла (там ключ есть только для активных).
* Фон работает «на лучших усилиях»: ошибки прохода не роняют процесс; при
  сбое метки пишутся, при недоступных ключах — пропускаются.
"""

from __future__ import annotations

import threading

from dsc_vfs_solvent.api import deps
from dsc_vfs_solvent.keyring import UserKeyError
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.models import Account
from dsc_vfs_solvent.storage.base import StorageDriver, StorageError
from dsc_vfs_solvent.storage.factory import build_driver

log = get_logger(__name__)

# По умолчанию: период цикла и максимальный возраст метки, по которому аккаунт
# снова попадает на проверку. Настраивается в AppSettings
# (account_probe_interval_seconds / account_probe_ttl_seconds).
DEFAULT_INTERVAL_SECONDS = 300
DEFAULT_MAX_AGE_SECONDS = 3600


def probe_account(
    db, settings, service, account: Account,
) -> tuple[bool | None, str | None]:
    """Проверить доступность одного аккаунта, обновить метку в БД.

    Возвращает (result, error): result — True/False (доступен/нет), error —
    текст ошибки (None при успехе). Только для аккаунтов, чей пароль удалось
    расшифровать (иначе вернёт None, None — ключ недоступен, не трогаем).

    Переиспользуется эндпоинтом «Проверить/перепроверить» и фоновым циклом.
    """
    # Пароль аккаунта расшифровываем через key-ring (user_key в основной
    # процесс не попадает). Если ключа нет — пропускаем.
    try:
        password = (
            service.decrypt_account_password(account.user_id, account.id)
            if account.password_cipher
            else ""
        )
    except UserKeyError:
        # Ключ пользователя недоступен — проверку выполнить нельзя.
        return None, None
    except Exception as exc:  # noqa: BLE001
        return None, str(exc)

    sr = settings.storage_retries or {}
    driver: StorageDriver | None = None
    try:
        driver = build_driver(
            account=account,
            password=password,
            chunk_size=settings.chunk_size,
            storage_timeouts=settings.storage_timeouts,
            op_retries=max(0, int(sr.get("attempts", 3))),
            retry_delay=max(0.0, float(sr.get("delay", 1.0))),
        )
        driver.prepare()
        result, error = True, None
    except StorageError as exc:
        result, error = False, str(exc)
    except Exception as exc:  # noqa: BLE001
        result, error = False, str(exc)
    finally:
        if driver is not None:
            try:
                driver.finish()
            except Exception:  # noqa: BLE001
                pass

    if result is not None:
        try:
            db.set_account_available(account.id, account.user_id, result, error)
        except Exception:  # noqa: BLE001
            log.warning("Не удалось сохранить метку доступности аккаунта id=%s", account.id)
    return result, error


class AccountProber:
    """Фоновый проверщик доступности аккаунтов (отдельный поток).

    Циклически запрашивает аккаунты, требующие проверки (по времени/пустой
    метке), и для тех, чей ключ доступен, обновляет `available`. Останавливается
    через `stop()`; поток демонический — при завершении процесса за ним не
    подчищаем принудительно.
    """

    def __init__(
        self,
        settings,
        interval_seconds: float | None = None,
        max_age_seconds: float | None = None,
    ) -> None:
        self._settings = settings
        self._interval = interval_seconds if interval_seconds is not None else getattr(
            settings, "account_probe_interval_seconds", DEFAULT_INTERVAL_SECONDS
        )
        self._max_age = max_age_seconds if max_age_seconds is not None else getattr(
            settings, "account_probe_ttl_seconds", DEFAULT_MAX_AGE_SECONDS
        )
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        """Запустить фоновый поток проверки (если ещё не запущен)."""
        if not self._interval:
            log.info("Фоновая проверка доступности аккаунтов выключена (интервал=0)")
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="account-probe", daemon=True
        )
        self._thread.start()
        log.info(
            "Фоновая проверка доступности аккаунтов запущена "
            "(интервал=%ss, max_age=%ss)",
            self._interval, self._max_age,
        )

    def stop(self) -> None:
        """Остановить фоновый поток."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self._probe_once()
            except Exception:
                log.exception("Ошибка фонового прохода проверки аккаунтов")
            self._stop.wait(self._interval)

    def probe_now(self) -> None:
        """Выполнить один полный проход проверки (для `--once`/тестов)."""
        self._probe_once()

    def _probe_once(self) -> None:
        db = deps.app_state.db
        settings = deps.app_state.settings or self._settings
        if db is None:
            return
        service = deps._get_keyring_service()
        accounts = db.list_accounts_needing_probe(self._max_age)
        for account in accounts:
            if self._stop.is_set():
                return
            try:
                probe_account(db, settings, service, account)
            except Exception:  # noqa: BLE001
                log.warning(
                    "Ошибка проверки аккаунта id=%s: %s",
                    account.id, __import__("traceback").format_exc().strip(),
                )


__all__ = ["AccountProber", "probe_account"]
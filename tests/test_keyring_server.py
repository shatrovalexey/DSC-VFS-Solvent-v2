"""Автотесты изолированного key-ring-процесса (хранитель ключей пользователей).

Проверяют клиент `KeyRingClient`: поведение при выключенном key-ring, реальный
запуск/остановку key-ring-процесса и передачу команд через IPC (`receive_key`,
`has_key`, `drop`, `decrypt_account`).

Дизайн (общий с вариантом B в worker): `user_key` наружу НЕ возвращается —
key-ring держит его в памяти и по запросу отдаёт лишь расшифрованный пароль
аккаунта. Реальная БД не нужна: `decrypt_account` с несуществующим аккаунтом
корректно возвращает ошибку через IPC, что подтверждает живой канал.
"""

from __future__ import annotations

import base64

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.keyring import UserKeyError
from dsc_vfs_solvent.keyring_server import KeyRingClient
from dsc_vfs_solvent.settings import AppSettings


def _settings(keyring_enabled=True) -> AppSettings:
    private_pem, public_pem = crypto.generate_rsa_keypair()
    return AppSettings(
        keyring_enabled=keyring_enabled,
        rsa_private_pem=private_pem,
        rsa_public_pem=public_pem,
        db_host="127.0.0.1",
        db_name="dsc_vfs_solvent_test_unused",
    )


def _wrap(key: RSA.RsaKey, user_key: str) -> str:
    """Зашифровать user_key открытым ключом сервера (как клиент в X-VFS-Key)."""
    return base64.b64encode(PKCS1_OAEP.new(key).encrypt(user_key.encode())).decode("ascii")


def test_disabled_raises():
    """При keyring_enabled=False любой вызов бросает UserKeyError."""
    client = KeyRingClient(_settings(keyring_enabled=False))
    assert client.enabled is False
    try:
        client.has_key(1)
        assert False, "ожидался UserKeyError (key-ring выключен)"
    except UserKeyError:
        pass


def test_dispatch_without_start_raises():
    """Включён, но процесс ещё не запущен — UserKeyError."""
    client = KeyRingClient(_settings(keyring_enabled=True))
    assert client.enabled is True
    try:
        client.has_key(1)
        assert False, "ожидался UserKeyError (key-ring не запущен)"
    except UserKeyError:
        pass


def test_start_stop_keyring_process():
    """Key-ring-процесс реально запускается и корректно останавливается."""
    client = KeyRingClient(_settings(keyring_enabled=True))
    client.start()
    assert client._process is not None
    assert client._process.is_alive()

    client.stop()
    proc = client._process
    if proc is not None:
        proc.join(timeout=3)
        assert not proc.is_alive()
    assert client._process is None
    assert client._conn is None


def test_receive_has_drop_over_live_keyring():
    """Канал жив: receive_key → has_key=True, drop → has_key=False."""
    settings = _settings(keyring_enabled=True)
    public_key = RSA.import_key(settings.rsa_public_pem)
    client = KeyRingClient(settings)
    client.start()
    try:
        assert client.has_key(7) is False
        client.receive_key(7, _wrap(public_key, "secret-user-key"))
        assert client.has_key(7) is True
        client.drop(7)
        assert client.has_key(7) is False
    finally:
        client.stop()


def test_decrypt_account_over_live_keyring_without_key():
    """Без ключа decrypt_account возвращает ошибку через IPC (канал живой)."""
    client = KeyRingClient(_settings(keyring_enabled=True))
    client.start()
    try:
        try:
            client.decrypt_account_password(7, 999)
            assert False, "ожидался UserKeyError (нет ключа пользователя)"
        except UserKeyError:
            pass
    finally:
        client.stop()


def test_decrypt_account_over_live_keyring_missing_account():
    """С ключом, но с несуществующим аккаунтом — ошибка по IPC."""
    settings = _settings(keyring_enabled=True)
    public_key = RSA.import_key(settings.rsa_public_pem)
    client = KeyRingClient(settings)
    client.start()
    try:
        client.receive_key(7, _wrap(public_key, "secret-user-key"))
        try:
            client.decrypt_account_password(7, 999_999)
            assert False, "ожидался UserKeyError (аккаунт не найден)"
        except UserKeyError:
            pass
    finally:
        client.stop()


def test_handshake_marks_ready():
    """После start() клиент готов (handshake прошёл), healthy() == True."""
    client = KeyRingClient(_settings(keyring_enabled=True))
    assert client.healthy() is False  # до старта — не готов
    client.start()
    try:
        assert client._ready is True
        assert client.healthy() is True
    finally:
        client.stop()
    assert client.healthy() is False  # после остановки — не готов


def test_auto_restart_after_process_death():
    """При падении процесса следующая команда перезапускает key-ring.

    Убиваем процесс напрямую; следующий запрос должен восстановить рабочий
    канал через `_restart` (процесс пересоздаётся, команда выполняется).
    """
    client = KeyRingClient(_settings(keyring_enabled=True))
    client.start()
    old_proc = client._process
    assert old_proc is not None and old_proc.pid is not None
    # Имитируем падение: процесс завершается сам по себе.
    old_proc.terminate()
    old_proc.join(timeout=3)
    # Следующая команда обязана перезапустить процесс и ответить корректно
    # (без ключа has_key → False), а не выбросить «key-ring недоступен».
    result = client.has_key(7)
    assert result is False
    new_proc = client._process
    assert new_proc is not None and new_proc.is_alive()
    # Это действительно новый процесс (другой pid/не тот же).
    assert new_proc.pid != old_proc.pid
    assert client.healthy() is True
    client.stop()
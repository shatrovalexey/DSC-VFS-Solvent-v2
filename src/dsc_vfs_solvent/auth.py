"""Сервис авторизации и многопользовательности.

Реализует регистрацию по e-mail с подтверждением кода из письма, вход по
паролю, выпуск и проверку токенов доступа, смену пароля, восстановление
пароля (сервер генерирует случайный пароль, отправляет его на e-mail и
требует смены при следующем входе) и удаление аккаунта с уничтожением
файлов. Пароли хранятся как HMAC-метки (соль + дайджест), токены — только
в виде SHA-256 хеша. Коды подтверждения e-mail хранятся только в виде
SHA-256 хеша.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import secrets

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.mailer import send_code
from dsc_vfs_solvent.models import Account, User
from dsc_vfs_solvent.settings import AppSettings

log = get_logger(__name__)


class AuthError(RuntimeError):
    """Ошибка аутентификации или авторизации."""


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def generate_code() -> str:
    """Сгенерировать одноразовый код подтверждения e-mail (6 цифр)."""
    return f"{secrets.randbelow(1_000_000):06d}"


def generate_random_password() -> str:
    """Сгенерировать случайный временный пароль."""
    return secrets.token_urlsafe(12)


def _is_valid_email(email: str) -> bool:
    """Простая проверка адреса электронной почты."""
    email = email.strip()
    if "@" not in email or len(email) > 128:
        return False
    local, _, domain = email.partition("@")
    return bool(local) and "." in domain


def register(
    db: Database,
    settings: AppSettings,
    username: str,
    password: str,
    user_key: str | None = None,
) -> User:
    """Создать нового пользователя (e-mail ещё не подтверждён).

    На e-mail отправляется одноразовый код подтверждения. Пока код не
    подтверждён, вход невозможен.
    """
    username = username.strip().lower()
    if not _is_valid_email(username):
        raise AuthError("Логин должен быть адресом электронной почты")
    if len(password) < 6:
        raise AuthError("Пароль должен содержать не менее 6 символов")
    if db.get_user_by_username(username) is not None:
        raise AuthError("Пользователь с таким e-mail уже существует")
    # Первый пользователь становится администратором.
    is_admin = db.count_users() == 0
    key = user_key or crypto.generate_user_key()
    key_cipher = crypto.wrap_user_key(key, password)
    user = db.create_user(
        username,
        crypto.hash_password(password),
        key_cipher=key_cipher,
        is_admin=is_admin,
        email_confirmed=False,
    )
    code = generate_code()
    db.create_verification_code(
        user.username,
        hash_token(code),
        purpose="verify_email",
        ttl=settings.code_ttl_seconds,
    )
    send_code(settings, user.username, code, "verify_email")
    return user


def verify_email(db: Database, username: str, code: str) -> User:
    """Подтвердить e-mail одноразовым кодом из письма."""
    user = db.get_user_by_username(username.strip().lower())
    if user is None:
        raise AuthError("Пользователь не найден")
    if user.email_confirmed:
        return user
    if not db.verify_code(
        user.username, hash_token(code.strip()), purpose="verify_email"
    ):
        raise AuthError("Неверный или истёкший код подтверждения")
    with db.session() as session:
        db_user = session.get(User, user.id)
        db_user.email_confirmed = True
    user.email_confirmed = True  # отразить факт подтверждения в возвращаемом объекте
    return user


def _authenticate_credentials(
    db: Database, username: str, password: str
) -> User:
    """Проверить e-mail/пароль и статус пользователя; вернуть пользователя.

    Используется обоими шагами 2FA-входа. Исключает неверные учётные данные,
    неподтверждённый/забаненный e-mail.
    """
    user = db.get_user_by_username(username.strip().lower())
    if user is None or not crypto.verify_password(password, user.password_hash):
        raise AuthError("Неверный e-mail или пароль")
    if not user.email_confirmed:
        raise AuthError("E-mail не подтверждён. Введите код из письма")
    if user.banned:
        # Бан действует до конца месяца установки и снимается автоматически
        # в начале следующего месяца.
        if user.banned_until is not None and user.banned_until <= dt.datetime.now(
            dt.timezone.utc
        ):
            db.set_user_banned(user.id, banned=False)
        else:
            raise AuthError("Пользователь забанен")
    return user


def login(
    db: Database,
    settings: AppSettings,
    username: str,
    password: str,
    token_ttl: int,
) -> tuple[User, str | None, str | None]:
    """Вход: проверить пароль; выдать токен или требовать 2FA.

    * dev (`settings.is_dev`) — токен выдаётся сразу (2FA отключена);
    * prod — на e-mail отправляется код 2FA, клиенту возвращается
      `challenge_id` (второй шаг — `complete_2fa_login`).

    Возвращает (user, challenge_id, token): в prod challenge_id не None,
    а token None; в dev — наоборот.
    """
    user = _authenticate_credentials(db, username, password)
    if settings.is_dev:
        token = generate_token()
        db.create_token(user.id, hash_token(token), ttl=token_ttl)
        return user, None, token

    code = generate_code()
    challenge_id = generate_token()
    db.create_login_challenge(
        challenge_id,
        user.username,
        hash_token(code),
        ttl=settings.code_ttl_seconds,
    )
    send_code(settings, user.username, code, "login_2fa")
    return user, challenge_id, None


def complete_2fa_login(
    db: Database,
    settings: AppSettings,
    username: str,
    code: str,
    challenge_id: str,
    token_ttl: int,
) -> tuple[User, str]:
    """Второй шаг входа (2FA): сверить код c challenge и выдать токен.

    Код одноразовый: при успехе challenge удаляется. Проверяет соответствие
    challenge_id указанному e-mail.
    """
    username = username.strip().lower()
    challenge = db.get_login_challenge(challenge_id, username)
    if challenge is None or challenge.code_hash != hash_token(code.strip()):
        raise AuthError("Неверный или истёкший код 2FA")
    db.consume_login_challenge(challenge_id)
    user = db.get_user_by_username(username)
    if user is None or user.banned:
        raise AuthError("Пользователь забанен")
    token = generate_token()
    db.create_token(user.id, hash_token(token), ttl=token_ttl)
    return user, token


def change_password(
    db: Database, user_id: int, old_password: str, new_password: str
) -> User:
    """Сменить пароль: проверить старый, сохранить новый."""
    user = db.get(User, user_id)
    if user is None:
        raise AuthError("Пользователь не найден")
    if not crypto.verify_password(old_password, user.password_hash):
        raise AuthError("Неверный текущий пароль")
    if len(new_password) < 6:
        raise AuthError("Новый пароль должен содержать не менее 6 символов")
    if not user.key_cipher:
        raise AuthError("У пользователя нет ключа шифрования")
    # Перешифровать ключ пользователя новым паролем (KEK).
    user_key = crypto.unwrap_user_key(user.key_cipher, old_password)
    new_key_cipher = crypto.wrap_user_key(user_key, new_password)
    with db.session() as session:
        db_user = session.get(User, user_id)
        db_user.password_hash = crypto.hash_password(new_password)
        db_user.key_cipher = new_key_cipher
        db_user.must_change_password = False
    return user


def reset_password(
    db: Database, settings: AppSettings, username: str, old_user_key: str | None = None
) -> None:
    """Восстановление пароля: сгенерировать случайный и отправить на e-mail.

    Новый пароль сразу становится действующим, а пользователь обязан сменить
    его при следующем входе (must_change_password=True). Так как старый ключ
    пользователя обёрнут старым паролем, при восстановлении генерируется
    новый ключ.

    Если передан `old_user_key` (старый ключ пользователя, сохранённый
    клиентом в localStorage и пришедший в X-VFS-Key), пароли аккаунтов
    хранилищ НЕ теряются: они расшифровываются старым ключом и заново
    шифруются новым ключом пользователя. Без `old_user_key` — как раньше,
    пароли аккаунтов нужно вводить заново.
    """
    user = db.get_user_by_username(username.strip().lower())
    if user is None:
        # Не раскрываем, существует ли пользователь.
        return
    new_password = generate_random_password()
    new_user_key = crypto.generate_user_key()
    new_key_cipher = crypto.wrap_user_key(new_user_key, new_password)
    with db.session() as session:
        db_user = session.get(User, user.id)
        db_user.password_hash = crypto.hash_password(new_password)
        db_user.key_cipher = new_key_cipher
        db_user.must_change_password = True
        db_user.email_confirmed = True

    # Перешифровка паролей аккаунтов старым ключом, если он передан.
    if old_user_key:
        _reencrypt_account_passwords(db, user.id, old_user_key, new_user_key)
    elif _has_account_passwords(db, user.id):
        log.info("Пароли аккаунтов пользователя id=%s не перешифрованы (нет старого ключа)", user.id)

    # Отправляем временный пароль на e-mail (лог-режим печатает в консоль).
    send_code(settings, user.username, new_password, "reset_password")


def _has_account_passwords(db: Database, user_id: int) -> bool:
    """Есть ли у пользователя аккаунты с паролями."""
    accounts = db.list_accounts(user_id)
    return any(a.password_cipher for a in accounts)


def _reencrypt_account_passwords(
    db: Database, user_id: int, old_user_key: str, new_user_key: str
) -> None:
    """Перешифровать пароли всех аккаунтов пользователя новым ключом.

    Каждый пароль аккаунта расшифровывается старым user_key и зашивается
    новым. Если какой-то пароль расшифровать не удалось (например, ключ
    не подходит), он остаётся нетронутым — пользователь введёт его заново.
    """
    accounts = db.list_accounts(user_id)
    reencrypted = 0
    with db.session() as session:
        for account in accounts:
            if not account.password_cipher:
                continue
            try:
                plain = crypto.decrypt_account_password(
                    account.password_cipher, old_user_key
                )
            except Exception:  # noqa: BLE001
                log.warning(
                    "Не удалось расшифровать пароль аккаунта id=%s при перешифровке",
                    account.id,
                )
                continue
            db_account = session.get(Account, account.id)
            if db_account is None:
                continue
            db_account.password_cipher = crypto.encrypt_account_password(
                plain, new_user_key
            )
            reencrypted += 1
    if reencrypted:
        log.info(
            "Перешифрованы пароли %s аккаунтов пользователя id=%s", reencrypted, user_id
        )


def delete_account(db: Database, user_id: int) -> None:
    """Снять регистрацию: удалить пользователя со всеми данными.

    Файлы и аккаунты удаляются каскадно; части файлов во внешних хранилищах
    уничтожаются на уровне StorageManager (purge всех файлов) до вызова
    этого метода.
    """
    db.delete_user(user_id)
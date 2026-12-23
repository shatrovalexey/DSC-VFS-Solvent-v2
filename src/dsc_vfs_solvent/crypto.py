"""Криптографические примитивы.

Замена устаревшего pycrypto на современный pycryptodome:

* AES-256-CFB для устаревших частей файлов (обратная совместимость с v1.x).
* AES-256-GCM для новых частей файлов с AAD (file_id:position).
* AES-256-GCM для шифрования конфигурации и паролей (аутентифицированное
  шифрование, защита от подмены данных).

ВНИМАНИЕ: пароль пользователя не хранится в открытом виде. Вместо этого
хранится только случайная соль и проверочная метка (HMAC), позволяющая
проверить правильность пароля без его восстановления.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets

from argon2 import low_level as argon2
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.PublicKey import RSA

AES_KEY_SIZE = 32  # AES-256
BLOCK_SIZE = AES.block_size  # 16 байт
SALT_SIZE = 16
ITERATIONS = 200_000

# Параметры Argon2id для хэширования паролей пользователей.
ARGON2_TIME_COST = 3
ARGON2_MEMORY_KIB = 65536  # 64 MiB
ARGON2_PARALLELISM = 4
ARGON2_HASH_LEN = 32


def derive_key(password: str, salt: bytes) -> bytes:
    """Получить ключ AES-256 из пароля через PBKDF2-HMAC-SHA256."""
    return hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        ITERATIONS,
        dklen=AES_KEY_SIZE,
    )


def encrypt_cfb(data: bytes, password: str) -> bytes:
    """Шифрование части файла: IV + AES-256-CFB."""
    salt = secrets.token_bytes(SALT_SIZE)
    key = derive_key(password, salt)
    iv = secrets.token_bytes(BLOCK_SIZE)
    cipher = AES.new(key, AES.MODE_CFB, iv)
    return salt + iv + cipher.encrypt(data)


def decrypt_cfb(payload: bytes, password: str) -> bytes:
    """Расшифрование части файла."""
    salt = payload[:SALT_SIZE]
    iv = payload[SALT_SIZE : SALT_SIZE + BLOCK_SIZE]
    ciphertext = payload[SALT_SIZE + BLOCK_SIZE :]
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_CFB, iv)
    return cipher.decrypt(ciphertext)


def encrypt_gcm(data: bytes, password: str) -> bytes:
    """Аутентифицированное шифрование (AES-256-GCM): salt|nonce|tag|ciphertext."""
    salt = secrets.token_bytes(SALT_SIZE)
    key = derive_key(password, salt)
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return salt + nonce + tag + ciphertext


def decrypt_gcm(payload: bytes, password: str) -> bytes:
    """Расшифрование AES-256-GCM с проверкой подлинности."""
    salt = payload[:SALT_SIZE]
    nonce = payload[SALT_SIZE : SALT_SIZE + 12]
    tag = payload[SALT_SIZE + 12 : SALT_SIZE + 12 + 16]
    ciphertext = payload[SALT_SIZE + 12 + 16 :]
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


MAGIC_GCM = b"GCM1"


def encrypt_aead(data: bytes, password: str, aad: bytes) -> bytes:
    """Аутентифицированное шифрование части файла (AES-256-GCM) с AAD.

    AAD привязывает шифротекст к файлу и позиции части: подмена позиции или
    вставка шифротекста в другой файл приводит к отклонению расшифровки.
    Формат: MAGIC | salt | nonce | tag | ciphertext.
    """
    salt = secrets.token_bytes(SALT_SIZE)
    key = derive_key(password, salt)
    nonce = secrets.token_bytes(12)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return MAGIC_GCM + salt + nonce + tag + ciphertext


def decrypt_aead(payload: bytes, password: str, aad: bytes) -> bytes:
    """Расшифрование AES-256-GCM с проверкой AAD и тега."""
    if len(payload) < len(MAGIC_GCM) or payload[: len(MAGIC_GCM)] != MAGIC_GCM:
        raise ValueError("Неизвестный формат шифротекста (ожидался GCM1)")
    rest = payload[len(MAGIC_GCM):]
    salt = rest[:SALT_SIZE]
    nonce = rest[SALT_SIZE : SALT_SIZE + 12]
    tag = rest[SALT_SIZE + 12 : SALT_SIZE + 12 + 16]
    ciphertext = rest[SALT_SIZE + 12 + 16 :]
    key = derive_key(password, salt)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    cipher.update(aad)
    return cipher.decrypt_and_verify(ciphertext, tag)


def is_aead_payload(payload: bytes) -> bool:
    """Проверить, что payload — формат GCM1 (а не устаревший CFB)."""
    return len(payload) >= len(MAGIC_GCM) and payload[: len(MAGIC_GCM)] == MAGIC_GCM


def new_password(length: int = 32) -> str:
    """Сгенерировать случайный пароль для части файла (hex)."""
    return secrets.token_hex(length // 2)


def hash_password(password: str) -> str:
    """Хеш пароля пользователя через Argon2id.

    Формат строки: `argon2id$v=19$m=<mem>,t=<time>,p=<par>$<salt_b64>$<hash_b64>`.
    Соль — случайная, параметры хранятся в самой строке, поэтому их можно
    менять без потери совместимости с уже сохранёнными хешами.
    """
    salt = secrets.token_bytes(SALT_SIZE)
    raw = argon2.hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=ARGON2_HASH_LEN,
        type=argon2.Type.ID,
        version=argon2.ARGON2_VERSION,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    hash_b64 = base64.b64encode(raw).decode("ascii")
    return (
        f"argon2id$v=19$m={ARGON2_MEMORY_KIB},t={ARGON2_TIME_COST},"
        f"p={ARGON2_PARALLELISM}${salt_b64}${hash_b64}"
    )


def verify_password(password: str, stored: str) -> bool:
    """Проверить пароль по сохранённому хешу (Argon2id).

    Поддерживается и устаревший формат `salt$hmac` (PBKDF2-эпоха): такие
    записи продолжают проверяться, но новые хеши всегда Argon2id.
    """
    if not stored:
        return False
    try:
        parts = stored.split("$")
        if parts[0] == "argon2id":
            # argon2id $ v=19 $ m=..,t=..,p=.. $ salt $ hash
            params = dict(
                item.split("=") for item in parts[2].split(",")
            )
            salt = base64.b64decode(parts[3].encode("ascii"))
            expected = base64.b64decode(parts[4].encode("ascii"))
            actual = argon2.hash_secret_raw(
                secret=password.encode("utf-8"),
                salt=salt,
                time_cost=int(params["t"]),
                memory_cost=int(params["m"]),
                parallelism=int(params["p"]),
                hash_len=len(expected),
                type=argon2.Type.ID,
                version=19,
            )
            return hmac.compare_digest(actual, expected)
    except (ValueError, AttributeError, KeyError, IndexError):
        pass
    # Устаревший формат: salt$hmac.
    try:
        salt_hex, digest = stored.split("$", 1)
        salt = bytes.fromhex(salt_hex)
    except (ValueError, AttributeError):
        return False
    expected = hmac.new(salt, password.encode("utf-8"), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, digest)


# -- Ключи пользователей ---------------------------------------------------

def generate_user_key() -> str:
    """Сгенерировать ключ пользователя (256 бит, hex-строка)."""
    return secrets.token_hex(32)


def wrap_user_key(user_key: str, password: str) -> str:
    """Обернуть ключ пользователя ключом, производным от пароля (KEK).

    На сервере хранится только результат этой функции — сам ключ
    пользователя серверу в открытом виде не передаётся.
    """
    payload = encrypt_gcm(user_key.encode("utf-8"), password)
    return base64.b64encode(payload).decode("ascii")


def unwrap_user_key(wrapped: str, password: str) -> str:
    """Развернуть ключ пользователя паролем (клиентская сторона)."""
    payload = base64.b64decode(wrapped.encode("ascii"))
    return decrypt_gcm(payload, password).decode("utf-8")


# -- Пароли аккаунтов хранилищ ----------------------------------------------

def encrypt_account_password(password: str, user_key: str) -> str:
    """Зашифровать пароль FTP/FTPS/SFTP/IMAP ключом пользователя."""
    payload = encrypt_gcm(password.encode("utf-8"), user_key)
    return base64.b64encode(payload).decode("ascii")


def decrypt_account_password(cipher_b64: str, user_key: str) -> str:
    """Расшифровать пароль аккаунта ключом пользователя."""
    payload = base64.b64decode(cipher_b64.encode("ascii"))
    return decrypt_gcm(payload, user_key).decode("utf-8")


# -- Ключи частей файлов (серверный master-ключ) ------------------------------

def generate_master_key() -> str:
    """Сгенерировать серверный master-ключ (256 бит, hex-строка)."""
    return secrets.token_hex(32)


def encrypt_node_password(password: str, master_key: str) -> str:
    """Зашифровать ключ части файла серверным master-ключом (AES-256-GCM).

    Служит защитой при компрометации БД: открытый ключ части (FileNode.password)
    в базе не хранится — только шифротекст, расшифруемый мастер-ключом, который
    в БД отсутствует (хранится в настройках сервера).
    """
    payload = encrypt_gcm(password.encode("utf-8"), master_key)
    return base64.b64encode(payload).decode("ascii")


def decrypt_node_password(cipher_b64: str, master_key: str) -> str:
    """Расшифровать ключ части файла серверным master-ключом."""
    payload = base64.b64decode(cipher_b64.encode("ascii"))
    return decrypt_gcm(payload, master_key).decode("utf-8")


# -- RSA-ключи сервера (транспорт ключей пользователя) -----------------------

def generate_rsa_keypair() -> tuple[str, str]:
    """Сгенерировать пару RSA-ключей сервера: (private_pem, public_pem)."""
    key = RSA.generate(2048)
    private_pem = key.export_key().decode("ascii")
    public_pem = key.publickey().export_key().decode("ascii")
    return private_pem, public_pem


def rsa_decrypt(ciphertext_b64: str, private_key_pem: str) -> bytes:
    """Расшифровать данные закрытым ключом сервера (RSA-OAEP)."""
    key = RSA.import_key(private_key_pem)
    cipher = PKCS1_OAEP.new(key)
    return cipher.decrypt(base64.b64decode(ciphertext_b64.encode("ascii")))
"""Публичные ссылки на скачивание файлов и их журнал.

Отдельный модуль (SRP): здесь собраны маршруты `/files/{id}/share`,
`/shares`, `/share/{token}` и вспомогательные функции работы с ссылками —
секретным токеном и снимком паролей аккаунтов (зашифрованным серверным
ключом), чтобы файл можно было скачать без авторизации.
"""

from __future__ import annotations

import base64
import json
import secrets
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.api.deps import (
    CurrentUser,
    CurrentUserKey,
    KeyRingService,
    SettingsDep,
    _make_public_driver_factory,
    get_db,
)
from dsc_vfs_solvent.api.schemas import (
    MessageResponse,
    ShareDownloadOut,
    ShareOut,
)
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.log import get_logger
from dsc_vfs_solvent.storage.manager import DriverCache, StorageManager

log = get_logger(__name__)

router = APIRouter(prefix="/api", tags=["shares"])


def _make_share_url(request: Request, token: str) -> str:
    """Собрать абсолютный URL публичной ссылки из текущего запроса."""
    base = str(request.base_url).rstrip("/")
    return f"{base}/api/share/{token}"


def _build_account_passwords_cipher(
    db: Database, file_id: str, user_id: int, svc: KeyRingService, master_key: str
) -> str:
    """Собрать и зашифровать снимок паролей аккаунтов файла.

    Для каждой части файла нужен пароль её аккаунта при скачивании.
    Анонимный запрос по ссылке не имеет ключа, поэтому пароли расшифровываются
    сейчас ключом владельца (через key-ring) и шифруются серверным
    master-ключом в JSON, сохраняемый в ссылке.

    Возвращает JSON-строку {account_id: cipher_b64}, зашифрованную
    master_key. Если у файла нет частей — пустая строка.
    """
    accounts: dict[int, str] = {}
    for node in db.repos.nodes.for_file(file_id, user_id):
        if node.account_id in accounts:
            continue
        account = db.repos.accounts.get(node.account_id, user_id)
        if account is None or not account.password_cipher:
            # Аккаунт без пароля (или исчез) — пропускаем, пароль не нужен.
            accounts[node.account_id] = ""
            continue
        password = svc.decrypt_cipher(user_id, account.password_cipher)
        accounts[node.account_id] = password
    if not accounts:
        return ""
    payload = json.dumps(accounts).encode("utf-8")
    # Base64-кодируем, чтобы сохранять бинарный шифротекст в текстовую колонку.
    return base64.b64encode(crypto.encrypt_gcm(payload, master_key)).decode(
        "ascii"
    )


def _public_passwords_from_cipher(cipher: str, master_key: str) -> dict[int, str]:
    """Расшифровать снимок паролей аккаунтов ссылки.

    Возвращает словарь account_id → расшифрованный пароль.
    """
    if not cipher:
        return {}
    payload = base64.b64decode(cipher.encode("ascii"))
    decrypted = crypto.decrypt_gcm(payload, master_key)
    raw = json.loads(decrypted.decode("utf-8"))
    return {int(k): str(v) for k, v in raw.items()}


@router.post("/files/{file_id}/share", response_model=ShareOut)
def create_share(
    file_id: str,
    request: Request,
    current_user: CurrentUser,
    svc: CurrentUserKey,
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> ShareOut:
    """Создать публичную ссылку на скачивание файла (без авторизации).

    Ссылка бессрочная; отзывается владельцем (`DELETE /shares/{link_id}`).
    Пароли аккаунтов частей фиксируются зашифрованными серверным ключом,
    чтобы файл можно было скачать без ключа владельца.
    """
    item = db.repos.files.get(file_id, current_user.id)
    if item is None:
        raise HTTPException(status_code=404, detail="Файл не найден")
    if not db.repos.nodes.for_file(file_id, current_user.id):
        raise HTTPException(status_code=400, detail="У файла нет частей — ссылка невозможна")

    token = secrets.token_urlsafe(16)
    snapshot = _build_account_passwords_cipher(
        db, file_id, current_user.id, svc, settings.master_key
    )
    link = db.repos.shares.create(
        user_id=current_user.id,
        file_id=file_id,
        token=token,
        account_passwords_cipher=snapshot,
    )
    return ShareOut(
        id=link.id,
        file_id=file_id,
        token=token,
        name=item.name,
        url=_make_share_url(request, token),
        disabled=False,
        created_at=link.created_at,
    )


@router.get("/shares", response_model=list[ShareOut])
def list_shares(
    request: Request,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> list[ShareOut]:
    """Все публичные ссылки пользователя."""
    out: list[ShareOut] = []
    for link in db.repos.shares.list_for_user(current_user.id):
        item = db.repos.files.get(link.file_id, current_user.id)
        out.append(ShareOut(
            id=link.id,
            file_id=link.file_id,
            token=link.token,
            name=item.name if item else "",
            url=_make_share_url(request, link.token),
            disabled=link.disabled,
            created_at=link.created_at,
        ))
    return out


@router.delete("/shares/{link_id}", response_model=MessageResponse)
def revoke_share(
    link_id: int,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> MessageResponse:
    """Отозвать публичную ссылку. Повторная активация невозможна."""
    if not db.repos.shares.revoke(link_id, current_user.id):
        raise HTTPException(status_code=404, detail="Ссылка не найдена")
    return MessageResponse(message="Ссылка отозвана")


@router.get("/shares/{link_id}/downloads", response_model=list[ShareDownloadOut])
def list_share_downloads(
    link_id: int,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> list:
    """Журнал скачиваний по публичной ссылке (виден только владельцу).

    Возвращает записи: IP, User-Agent, Referer и время каждого скачивания.
    """
    if db.repos.shares.owned(link_id, current_user.id) is None:
        raise HTTPException(status_code=404, detail="Ссылка не найдена")
    return db.repos.shares.list_downloads(link_id, current_user.id)


@router.get("/share/{token}")
def download_via_share(
    token: str,
    request: Request,
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> StreamingResponse:
    """Скачать файл по публичной ссылке (без авторизации).

    Токен является «паролем» ссылки. Отозванные ссылки не действуют.
    Каждое скачивание фиксируется в журнале (IP и заголовки запроса),
    доступном владельцу ссылки.
    """
    link = db.repos.shares.by_token(token)
    if link is None:
        raise HTTPException(status_code=404, detail="Ссылка не найдена или отозвана")
    item = db.repos.files.get(link.file_id, link.user_id)
    if item is None or not db.repos.nodes.for_file(link.file_id, link.user_id):
        raise HTTPException(status_code=404, detail="Файл не найден")

    # Собираем обезличенную информацию о запросе для журнала: IP и заголовки.
    forwarded = request.headers.get("x-forwarded-for")
    ip = forwarded.split(",")[0].strip() if forwarded else ""
    if not ip and request.client is not None:
        ip = request.client.host or ""
    user_agent = request.headers.get("user-agent", "")
    referer = request.headers.get("referer", "")
    try:
        db.repos.shares.record_download(
            link_id=link.id,
            user_id=link.user_id,
            ip=ip[:64],
            user_agent=user_agent,
            referer=referer[:2048],
        )
    except Exception:
        log.exception("Не удалось записать журнал скачивания по ссылке %s", token)

    passwords = _public_passwords_from_cipher(
        link.account_passwords_cipher, settings.master_key
    )
    factory = _make_public_driver_factory(settings, passwords)
    manager = StorageManager(
        db=db,
        chunk_size=settings.chunk_size,
        driver_factory=factory,
        driver_cache=DriverCache(factory),
        master_key=settings.master_key,
    )
    filename = Path(item.name).name

    def iterfile():
        yield from manager.fetch_parts_stream(link.file_id, user_id=link.user_id)

    return StreamingResponse(
        iterfile(),
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
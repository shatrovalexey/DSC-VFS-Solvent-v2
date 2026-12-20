"""Маршруты TLS/WebDAV: статус шлюза и клиентские сертификаты (mTLS).

Пользователь может:
* выпустить и скачать личный клиентский сертификат (PKCS#12) для входа
  в WebDAV по mTLS — вместо пароля;
* просматривать и отзывать свои клиентские сертификаты.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import Response

from dsc_vfs_solvent import crypto
from dsc_vfs_solvent.api.deps import (
    CurrentUser,
    CurrentUserKey,
    SettingsDep,
    get_db,
)
from dsc_vfs_solvent.api.schemas import (
    ClientCertIssued,
    ClientCertIssueRequest,
    ClientCertOut,
)
from dsc_vfs_solvent.db import Database
from dsc_vfs_solvent.keyring import UserKeyError
from dsc_vfs_solvent.mtls import MTLSStore

router = APIRouter(prefix="/api", tags=["webdav"])


@router.get(
    "/webdav/certificate/status",
    description="Информация об HTTPS и адресе монтирования WebDAV.",
)
def certificate_status(settings: SettingsDep) -> dict:
    """Вернуть адрес шлюза WebDAV для GUI."""
    scheme = "https"
    host = settings.api_host
    port = settings.api_port
    url = f"{scheme}://{host}:{port}"
    return {
        "enabled": True,
        "url": url,
        "dav_url": f"{url}/dav",
    }


# -- Клиентские сертификаты (mTLS) ----------------------------------------


@router.post(
    "/webdav/client-cert",
    response_model=ClientCertIssued,
    description=(
        "Выпустить личный клиентский сертификат для mTLS-входа в WebDAV "
        "(вместо пароля). Требует ключа пользователя (X-VFS-Key), который "
        "привязывается к сертификату."
    ),
)
def issue_client_cert(
    current_user: CurrentUser,
    svc: CurrentUserKey,
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
    body: ClientCertIssueRequest,
) -> ClientCertIssued:
    """Выпустить клиентский сертификат пользователя (mTLS) и привязать user_key."""
    try:
        user_key_raw = svc.raw_for_client_cert(current_user.id)
    except UserKeyError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store = MTLSStore(settings.data_dir)
    _cert_path, _p12_path, fingerprint = store.issue_client_cert(
        current_user.id, user_key_raw
    )
    # user_key привязывается к сертификату, зашифрованный master-key'ом.
    user_key_cipher = crypto.encrypt_node_password(user_key_raw, settings.master_key)
    cert = db.create_client_certificate(
        current_user.id,
        fingerprint,
        user_key_cipher,
        label=body.label or current_user.username,
    )
    return ClientCertIssued(
        id=cert.id,
        fingerprint=cert.fingerprint,
        message="Сертификат выпущен. Скачайте его и используйте как учётную запись WebDAV.",
    )


@router.get(
    "/webdav/client-certs",
    response_model=list[ClientCertOut],
    description="Список клиентских сертификатов пользователя (для mTLS WebDAV).",
)
def list_client_certs(
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> list[ClientCertOut]:
    """Все клиентские сертификаты текущего пользователя."""
    return list(db.list_client_certificates(current_user.id))


@router.get(
    "/webdav/client-cert/{cert_id}/download",
    response_class=Response,
    description="Скачать клиентский сертификат (PKCS#12) для импорта в клиент.",
)
def download_client_cert(
    cert_id: int,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
    settings: SettingsDep,
) -> Response:
    """Вернуть PFX/P12-файл личного сертификата пользователя."""
    cert = db.client_certificate_owned(cert_id, current_user.id)
    if cert is None:
        raise HTTPException(status_code=404, detail="Сертификат не найден")
    store = MTLSStore(settings.data_dir)
    candidates = store.client_cert_paths(cert.fingerprint)
    p12 = next((p for p in candidates if p.suffix.lower() == ".p12"), None)
    if p12 is None or not p12.exists():
        raise HTTPException(status_code=404, detail="Файл сертификата не найден")
    return Response(
        content=p12.read_bytes(),
        media_type="application/x-pkcs12",
        headers={
            "Content-Disposition": f'attachment; filename="dsc-vfs-{cert.fingerprint[:12]}.p12"'
        },
    )


@router.delete(
    "/webdav/client-cert/{cert_id}",
    description="Отозвать клиентский сертификат (перестанет пускать в WebDAV).",
)
def revoke_client_cert(
    cert_id: int,
    current_user: CurrentUser,
    db: Annotated[Database, Depends(get_db)],
) -> dict:
    """Отозвать клиентский сертификат текущего пользователя."""
    if not db.revoke_client_certificate(cert_id, current_user.id):
        raise HTTPException(status_code=404, detail="Сертификат не найден")
    return {"ok": True, "message": "Сертификат отозван"}
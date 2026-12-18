"""Маршруты выдачи TLS-сертификата для WebDAV.

Пользователь может скачать самоподписанный публичный сертификат сервера,
чтобы добавить его в доверенные хранилище подключаемого клиента (Windows,
macOS, Linux/davfs2) и монтировать WebDAV по https:// без предупреждений
о самоподписанном сертификате.
"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse

from dsc_vfs_solvent.api.deps import SettingsDep
from dsc_vfs_solvent.tls import load_certificate_pem

router = APIRouter(prefix="/api", tags=["webdav"])


@router.get(
    "/webdav/certificate",
    response_class=PlainTextResponse,
    description="Скачать публичный TLS-сертификат сервера (PEM) для доверия WebDAV.",
)
def download_certificate(
    settings: SettingsDep,
    download: Annotated[bool, Query(description="Скачать как файл")] = True,
) -> PlainTextResponse:
    """Вернуть содержимое публичного сертификата (PEM) или ошибку."""

    cert = load_certificate_pem(settings.tls_cert_path)
    if cert is None:
        raise HTTPException(
            status_code=404,
            detail="TLS-сертификат не найден.",
        )
    if download:
        headers = {
            "Content-Disposition": 'attachment; filename="dsc-vfs-solvent-cert.pem"',
            "Content-Type": "application/x-pem-file",
        }
        return PlainTextResponse(cert, headers=headers)
    return PlainTextResponse(cert)


@router.get(
    "/webdav/certificate/status",
    description="Информация о включённом HTTPS и адресе монтирования WebDAV.",
)
def certificate_status(settings: SettingsDep) -> dict:
    """Вернуть статус TLS и адрес шлюза WebDAV для GUI."""
    scheme = "https"
    host = settings.api_host
    port = settings.api_port
    url = f"{scheme}://{host}:{port}"
    return {
        "enabled": True,
        "certificate_available": load_certificate_pem(settings.tls_cert_path) is not None,
        "url": url,
        "dav_url": f"{url}/dav",
    }
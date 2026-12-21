"""Репозиторий `ClientCertificate`: зарегистрированные клиентские сертификаты (mTLS).

Образец разбиения большого класса `Database` на доменные репозитории: берём
один автономный домен (`client_certificates`), переносим его методы из
`Database` сюда как связную единицу. Сессия берётся из общего ядра
(`db.session()` — движок, повтор и управление транзакцией там, не дублируем).
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import select

from dsc_vfs_solvent.models import ClientCertificate
from dsc_vfs_solvent.repos.base import BaseRepo

# Срок жизни выданного клиентского сертификата по умолчанию (825 дней ≈ 27 мес).
DEFAULT_CERT_TTL_DAYS = 825


class CertRepo(BaseRepo):
    """Операции над таблицей `client_certificates`.

    Содержит только методы одного домена. Принимает ядро БД (объект с методом
    `session()`), которое владеет движком/сессией и повтором соединения.
    """

    def create(
        self,
        user_id: int,
        fingerprint: str,
        user_key_cipher: str,
        label: str = "",
        expires_at: dt.datetime | None = None,
    ) -> ClientCertificate:
        """Зарегистрировать выданный клиентский сертификат в БД."""
        if expires_at is None:
            expires_at = dt.datetime.now(dt.UTC) + dt.timedelta(days=DEFAULT_CERT_TTL_DAYS)
        with self.session() as s:
            cert = ClientCertificate(
                user_id=user_id,
                fingerprint=fingerprint,
                user_key_cipher=user_key_cipher,
                label=label,
                expires_at=expires_at,
            )
            s.add(cert)
            s.flush()
            s.refresh(cert)
            return cert

    def by_fingerprint(self, fingerprint: str) -> ClientCertificate | None:
        """Активный (не отозванный) клиентский сертификат по отпечатку.

        Используется при авторизации WebDAV по предъявленному сертификату
        (mTLS). Просроченные и отозванные не возвращаются.
        """
        with self.session() as s:
            now = dt.datetime.now(dt.UTC)
            return s.scalar(
                select(ClientCertificate).where(
                    ClientCertificate.fingerprint == fingerprint,
                    ClientCertificate.revoked.is_(False),
                    ClientCertificate.expires_at > now,
                )
            )

    def owned(self, cert_id: int, user_id: int) -> ClientCertificate | None:
        """Сертификат по id, принадлежащий пользователю."""
        with self.session() as s:
            return s.scalar(
                select(ClientCertificate).where(
                    ClientCertificate.id == cert_id,
                    ClientCertificate.user_id == user_id,
                )
            )

    def list_for_user(self, user_id: int) -> list[ClientCertificate]:
        """Все клиентские сертификаты пользователя (новые первыми)."""
        with self.session() as s:
            return list(
                s.scalars(
                    select(ClientCertificate)
                    .where(ClientCertificate.user_id == user_id)
                    .order_by(ClientCertificate.issued_at.desc())
                )
            )

    def revoke(self, cert_id: int, user_id: int) -> bool:
        """Отозвать клиентский сертификат владельца."""
        with self.session() as s:
            cert = s.scalar(
                select(ClientCertificate).where(
                    ClientCertificate.id == cert_id,
                    ClientCertificate.user_id == user_id,
                )
            )
            if cert is None:
                return False
            cert.revoked = True
            return True
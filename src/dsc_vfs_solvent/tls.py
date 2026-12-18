"""Самоподписанный TLS-сертификат для WebDAV (HTTPS).

Проект «из коробки» работает по HTTP, но для надёжного монтирования WebDAV
как виртуального диска (и чтобы клиенты вроде Windows/macOS/davfs2 не
отказывались от незащищённого соединения) можно включить HTTPS с
самоподписанным сертификатом.

Модуль генерирует и сохраняет сертификат X.509 (RSA-2048, SHA-256) вместе с
закрытым ключом в каталоге данных (`data/tls/`). Закрытый ключ нужен лишь
серверу для установки TLS; пользователю отдаётся публичный сертификат, который
тот добавляет в доверенные хранилище клиентской ОС.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from dsc_vfs_solvent.log import get_logger

log = get_logger(__name__)

CERT_VALID_DAYS = 825  # 825 дней ≈ сертификаты Let's Encrypt не используются, но срок разумный


def _build_san(hosts: list[str]) -> x509.SubjectAlternativeName:
    """Собрать Subject Alternative Name из списка имён/IP-адресов.

    Пустые значения и глобально невалидные IP (например 0.0.0.0) отбрасываются,
    чтобы сертификат не содержал бесполезных записи.
    """
    dns_names: list[str] = []
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for h in hosts:
        h = (h or "").strip()
        if not h or h.startswith("*."):
            continue
        try:
            ips.append(ipaddress.ip_address(h.split("%")[0].strip()))
        except ValueError:
            dns_names.append(h)
    return x509.SubjectAlternativeName(
        [x509.DNSName(d) for d in dns_names] + [x509.IPAddress(ip) for ip in ips]
    )


def ensure_certificate(
    data_dir: Path,
    hosts: list[str],
    overwrite: bool = False,
) -> tuple[Path, Path]:
    """Сгенерировать (при отсутствии) самоподписанный сертификат и ключ.

    Возвращает пару `(cert_path, key_path)` в каталоге `data_dir/tls`.
    Если файлы уже существуют и `overwrite=False`, ничего не пересоздаётся.
    """
    tls_dir = data_dir / "tls"
    tls_dir.mkdir(parents=True, exist_ok=True)
    cert_path = tls_dir / "cert.pem"
    key_path = tls_dir / "key.pem"

    if cert_path.exists() and key_path.exists() and not overwrite:
        log.info("TLS: найден существующий сертификат %s", cert_path)
        return cert_path, key_path

    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "dsc-vfs-solvent"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "dsc-vfs-solvent"),
        ]
    )
    now = dt.datetime.now(dt.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=CERT_VALID_DAYS))
        .add_extension(_build_san(hosts), critical=False)
        .add_extension(
            x509.BasicConstraints(ca=True, path_length=None),
            critical=True,
        )
        .sign(private, hashes.SHA256())
    )

    cert_path.write_bytes(
        certificate.public_bytes(serialization.Encoding.PEM)
    )
    key_path.write_bytes(
        private.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    # Закрытый ключ доступен только пользователю сервера.
    try:
        key_path.chmod(0o600)
    except OSError:  # практично для сред, где chmod ограничен
        pass
    log.info("TLS: сгенерирован самоподписанный сертификат %s (SAN=%s)", cert_path, "; ".join(hosts))
    return cert_path, key_path


def load_certificate_pem(cert_path: Path) -> str | None:
    """Вернуть содержимое сертификата (PEM) или None, если файла нет."""
    try:
        return cert_path.read_text(encoding="utf-8")
    except (OSError, FileNotFoundError):
        return None
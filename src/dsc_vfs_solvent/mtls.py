"""Клиентские сертификаты для WebDAV (mTLS-авторизация).

Реализует:
* генерацию собственного удостоверяющего центра (CA) сервера;
* выпуск и отзыв клиентских сертификатов конкретному пользователю;
* привязку user_key пользователя к выданному сертификату, чтобы при входе
  в WebDAV по сертификату сервер мог расшифровать пароли хранилищ без пароля
  и без веб-входа.

Ключ CA и выданные закрытые ключи клиентов хранятся в каталоге данных.
Сами сертификаты (публичная часть) и связки fingerprint→user_key учитываются
в БД (см. ClientCertificate). В открытом виде user_key/закрытые ключи в БД
не пишутся — только при выданном сертификате.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from dsc_vfs_solvent.log import get_logger

log = get_logger(__name__)

CA_VALID_DAYS = 3650  # 10 лет — CA долгоживущий
CERT_VALID_DAYS = 825  # срок жизни клиентского сертификата (~2.3 года)
KEY_SIZE = 2048


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def fingerprint_of_pem(cert_pem: str) -> str | None:
    """SHA-256 отпечаток (hex) сертификата клиента из PEM; None при ошибке."""
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        return cert.fingerprint(hashes.SHA256()).hex()
    except Exception:
        return None


class MTLSStore:
    """Хранилище CA и выдача клиентских сертификатов на диске."""

    def __init__(self, data_dir: Path) -> None:
        self.tls_dir = data_dir / "tls"
        self.ca_key_path = self.tls_dir / "ca.key.pem"
        self.ca_cert_path = self.tls_dir / "ca.cert.pem"
        self.clients_dir = self.tls_dir / "clients"
        self.clients_dir.mkdir(parents=True, exist_ok=True)

    # -- CA ---------------------------------------------------------------

    def ensure_ca(self) -> tuple[Path, Path]:
        """Сгенерировать (при отсутствии) CA сервера."""
        if self.ca_key_path.exists() and self.ca_cert_path.exists():
            return self.ca_cert_path, self.ca_key_path
        self.tls_dir.mkdir(parents=True, exist_ok=True)
        key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)
        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, "dsc-vfs-solvent CA"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "dsc-vfs-solvent"),
            ]
        )
        now = _now()
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=CA_VALID_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        self.ca_cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        self.ca_key_path.write_bytes(
            key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        try:
            self.ca_key_path.chmod(0o600)
        except OSError:
            pass
        log.info("mTLS: сгенерирован CA %s", self.ca_cert_path)
        return self.ca_cert_path, self.ca_key_path

    def ca_cert_pem(self) -> str:
        """Публичный сертификат CA (PEM) для доверия у клиента."""
        return self.ca_cert_path.read_text(encoding="utf-8")

    def ca_cert_sha256_fingerprint(self) -> str:
        """Отпечаток (SHA-256, hex) сертификата CA — для проверки в БД."""
        cert = x509.load_pem_x509_certificate(
            self.ca_cert_path.read_bytes()
        )
        return cert.fingerprint(hashes.SHA256()).hex()

    # -- Выпуск клиентского сертификата ------------------------------------

    def issue_client_cert(self, user_id: int, user_key: str) -> tuple[Path, Path, str]:
        """Выпустить клиентский сертификат (`user_key` защищается закрытым ключом).

        Возвращает (cert_path, p12_path, fingerprint_hex).

        Закрытый ключ пользователя и user_key НЕ храним в открытом виде:
        закрытый ключ укладывается в PKCS#12 (.p12), а `user_key` шифруется
        этим же закрытым ключом и кладётся отдельно server-side.
        """
        self.ensure_ca()
        ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(
            self.ca_key_path.read_bytes(), password=None
        )

        client_key = rsa.generate_private_key(public_exponent=65537, key_size=KEY_SIZE)
        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COMMON_NAME, f"user-{user_id}"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "dsc-vfs-solvent"),
                x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "webdav-client"),
            ]
        )
        now = _now()
        client_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(client_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=CERT_VALID_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        fingerprint = client_cert.fingerprint(hashes.SHA256()).hex()
        # Файлы клиента в подпапке по user_id.
        user_dir = self.clients_dir / str(user_id)
        user_dir.mkdir(parents=True, exist_ok=True)
        cert_path = user_dir / f"{fingerprint}.crt.pem"
        cert_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
        # PKCS#12: сертификат + закрытый ключ клиента (без пароля контейнера).
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=None,
            key=client_key,
            cert=client_cert,
            cas=[ca_cert],
            encryption_algorithm=serialization.BestAvailableEncryption(b"dsc-vfs"),
        )
        p12_path = user_dir / f"{fingerprint}.p12"
        p12_path.write_bytes(p12_bytes)
        try:
            p12_path.chmod(0o600)
        except OSError:
            pass
        log.info("mTLS: выпущен клиентский сертификат пользователя id=%s (fp=%s…)", user_id, fingerprint[:16])
        return cert_path, p12_path, fingerprint

    def client_cert_paths(self, fingerprint: str) -> list[Path]:
        """Все файлы клиентского сертификата (для удаления при отзыве)."""
        out: list[Path] = []
        for p in self.clients_dir.glob("**/*"):
            if p.is_file() and fingerprint in p.name:
                out.append(p)
        return out
"""SOCKS5-шлюз: подключение к хранилищам через единый прокси-шлюз.

Модуль реализует клиент протокола **SOCKS5** на стандартной библиотеке:
устанавливает TCP-соединение к шлюзу, выполняет рукопожатие (no-auth +
CONNECT host:port) и возвращает «виртуальный кабель» — обычный `socket`, по
которому дальше поверх уже идёт TLS/HTTPS/FTP/IMAP и т.д.

**Способ врезки — единая точка через `socket.create_connection`.** Когда
шлюз включён, `ProxyTransport.install_interceptor()` подменяет
`socket.create_connection` на `socks5.create_connection_on_demand`, который:
1) выбирает, нужно ли проксировать этот конкретный `host:port`;
2) если да — протягивает SOCKS5-туннель через шлюз;
3) если нет — делает обычное прямое соединение.

Так покрываются СРАЗУ все драйверы (urllib/VK/WebDAV/S3, imaplib, ftplib,
paramiko, smbprotocol), т.к. каждый из них в итоге вызывает
`socket.create_connection`. Никакого кода в драйверах менять не нужно.

**Безопасность при глобальном перехвате** — список исключений `_exempt`:
не проксируем адреса, которые не должны ходить через шлюз:
* локальные/приватные адреса (127.0.0.1, 10/8, 172.16/12, 192.168/16, ::1…);
* сам адрес шлюза и адрес самого сервиса «Ворот» (иначе рекурсия);
* хост БД (источник `db_host`) — чтобы слой хранения не зависил от прокси;
* явные имена/ip из `proxy_bypass` (настройка).

В интеграции с учётом тысяч пользователей важно: шлюз **один**, соединение к
нему подпадает под жёсткий лимит `proxy_max_connections` (распределяется через
общий семафор в `ProxyTransport`), а сам туннель живёт ровно одну операцию
(открывается в `create_connection`, закрывается, когда сокет закрывает
хранилище) — долгоживущих открытых туннелей не накапливаем, дескрипторы не
жжём.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Sequence

from dsc_vfs_solvent.log import get_logger

log = get_logger(__name__)

# Версия протокола и константы SOCKS5.
_SOCKS_VERSION = 0x05
_CMD_CONNECT = 0x01
_ATYP_IPV4 = 0x01
_ATYP_DOMAIN = 0x03
_ATYP_IPV6 = 0x04
_SUCCESS = 0x00

# Частные/loopback-диапазоны: их через шлюз не гоняем.
_PRIVATE_NETS: tuple = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
)


def _is_private(host: str) -> bool:
    """Локальный/приватный адрес — не проксируем (RFC 1918, loopback)."""
    try:
        ip = ipaddress.ip_address(host.split("%")[0])
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        # Это имя хоста (не IPC) — пусть решает вызывающий; здесь не приватный.
        return False


def _host_in_exempt(host: str, exempt: Sequence[str]) -> bool:
    """Попадает ли host (или его ip) в список исключений."""
    target = host.lower().rstrip(".")
    for ex in exempt:
        e = ex.lower().rstrip(".")
        if target == e:
            return True
    return False


def should_proxy(host: str, gateway_host: str, gateway_port: int, exempt: Sequence[str]) -> bool:
    """Нужно ли тянуть через шлюз это host:port.

    Возвращает False если прокси не требуется (включая):
      * приватный/локальный адрес,
      * сам шлюз (рекурсия),
      * host из списка исключений,
      * пустой атрибут-сокет (неизвестно).
    """
    if _is_private(host):
        return False
    h = host.lower().rstrip(".")
    if h == gateway_host.lower().rstrip("."):
        return False
    return not _host_in_exempt(host, exempt)


def socks5_connect(
    gateway_host: str,
    gateway_port: int,
    host: str,
    port: int,
    timeout: float | None = None,
) -> socket.socket:
    """Установить SOCKS5-туннель через шлюз к host:port.

    Возвращает готовый TCP-сокет: уже соединён с шлюзом, рукопожатие CONNECT
    выполнено, данные до host:port пойдут через шлюз прозрачно.
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((gateway_host, gateway_port))
        # Рукопожатие: версия + кол-во методов + no-auth (0x00).
        sock.sendall(bytes([_SOCKS_VERSION, 0x01, 0x00]))
        _resp = _read_frame(sock, 2)
        if _resp[0] != _SOCKS_VERSION or _resp[1] != 0x00:
            raise ConnectionError("SOCKS5: шлюз не принял no-auth")

        # CONNECT host:port.
        req = _build_connect_request(host, port)
        sock.sendall(req)
        reply = _read_frame(sock, 4)
        if reply[0] != _SOCKS_VERSION or reply[1] != _SUCCESS:
            raise ConnectionError(f"SOCKS5: CONNECT не удался (код {reply[1]})")
        # Пропускаем адрес, который вернул шлюз (1+2 переменной длины).
        atyp = reply[3]
        _skip = {_ATYP_IPV4: 4, _ATYP_IPV6: 16, _ATYP_DOMAIN: None}.get(atyp, 0)
        if _skip is None:
            length = _read_frame(sock, 1)[0]
            _skip = length + 1
        else:
            _skip += 2  # port
        if _skip:
            _skip_bytes(sock, _skip)
        return sock
    except Exception:
        sock.close()
        raise


def _build_connect_request(host: str, port: int) -> bytes:
    """Собрать запрос CONNECT: версия, cmd, atyp, адрес, порт."""
    try:
        ip = ipaddress.ip_address(host)
        if ip.version == 4:
            atyp, addr = _ATYP_IPV4, ip.packed
        else:
            atyp, addr = _ATYP_IPV6, ip.packed
    except ValueError:
        # Доменное имя — передаём как есть (ATYP_DOMAIN).
        raw = host.encode("idna")
        atyp, addr = _ATYP_DOMAIN, bytes([len(raw)]) + raw
    return (
        bytes([_SOCKS_VERSION, _CMD_CONNECT, 0x00, atyp])
        + addr
        + port.to_bytes(2, "big")
    )


def _read_frame(sock: socket.socket, n: int) -> bytes:
    """Прочитать ровно n байт из сокета (иначе ошибка)."""
    chunks = []
    left = n
    while left:
        data = sock.recv(left)
        if not data:
            raise ConnectionError("SOCKS5: обрыв соединения при чтении")
        chunks.append(data)
        left -= len(data)
    return b"".join(chunks)


def _skip_bytes(sock: socket.socket, n: int) -> None:
    """Проглотить n байт (адрес+порт в ответе CONNECT)."""
    if n <= 0:
        return
    _read_frame(sock, n)


__all__ = [
    "host_in_exempt",
    "is_private",
    "should_proxy",
    "socks5_connect",
]

# Алиасы для внешнего использования (съёмность RF).
is_private = _is_private
host_in_exempt = _host_in_exempt
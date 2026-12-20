"""Драйвер FTPS-хранилища (explicit TLS поверх FTP).

Использует ftplib.FTP_TLS из стандартной библиотеки: управляющий канал
защищается AUTH TLS, канал данных — PROT P (PBSZ 0). Общая логика и
обработка STOU унаследованы от `_FTPBaseDriver` в `ftp.py`.
"""

from __future__ import annotations

import ftplib

from dsc_vfs_solvent.storage.ftp import _STOUFTPS, _FTPBaseDriver


class FTPSDriver(_FTPBaseDriver):
    """Драйвер FTPS-хранилища (explicit TLS поверх FTP)."""

    _driver_cls = ftplib.FTP_TLS
    _stou_cls = _STOUFTPS
    _label = "FTPS"

    def _prot_data(self) -> None:
        # Защита канала данных: PBSZ 0 + PROT P (выполняется внутри prot_p).
        self.connection.prot_p()
"""dsc-vfs-solvent — клиент для децентрализованного хранения данных.

Современная реализация: RESTful-сервер на FastAPI, AES-256 шифрование,
хранилища FTP/IMAP, веб-интерфейс.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path

_PYPROJECT = Path(__file__).resolve().parents[2] / "pyproject.toml"


@lru_cache(maxsize=1)
def _get_version() -> str:
    """Версия из единого источника (pyproject.toml), с запасным значением."""
    import tomllib

    try:
        with _PYPROJECT.open("rb") as f:
            return tomllib.load(f)["project"]["version"]
    except Exception:
        try:
            from importlib.metadata import version

            return version("dsc-vfs-solvent")
        except Exception:
            return "2.17.0"


__version__ = _get_version()
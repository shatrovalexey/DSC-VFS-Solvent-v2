"""Репозитории доступа к данным (тонкие объекты над `Database.session`).

Каждый репозиторий — объект одного домена БД: берёт сессию из общего ядра
`Database.session()` (там живут движок, повтор при обрыве соединения и
управление транзакцией контекстного менеджера) и содержит только операции
над своими таблицами. Это разбивает большой класс `Database` (класс-бог) на
небольшие связные части (SRP), а общий механизм сессии остаётся ОДНИМ на
всех — не дублируется (DRY).

`Repos` — фабрика-«дерево»: один объект держит тонкое ядро БД и собирает
все доменные репозитории в иерархию `Repos.<домен>`. Сам `Database` хранит
инстанс `Repos` и делегирует ему методы (обратная совместимость для
потребителей, которые ходят через `db.<метод>`).
"""

from __future__ import annotations

from dsc_vfs_solvent.repos.accounts import AccountRepo
from dsc_vfs_solvent.repos.base import BaseRepo
from dsc_vfs_solvent.repos.certs import CertRepo
from dsc_vfs_solvent.repos.codes import ChallengeRepo, CodeRepo
from dsc_vfs_solvent.repos.files import FileRepo
from dsc_vfs_solvent.repos.folders import FolderRepo
from dsc_vfs_solvent.repos.nodes import NodeRepo
from dsc_vfs_solvent.repos.shares import ShareRepo
from dsc_vfs_solvent.repos.tasks import TaskRepo
from dsc_vfs_solvent.repos.tokens import TokenRepo
from dsc_vfs_solvent.repos.users import UserRepo


class Repos:
    """Дерево доменных репозиториев: `Repos.<домен>`.

    Собирает все репозитории поверх одного тонкого ядра БД (`db`).
    Сессия, движок и повтор соединения живут в ядре; репозитории её
    переиспользуют (DRY) и не знают о внутренностях хранилища (SRP).
    """

    def __init__(self, db) -> None:
        self._db = db
        self.users = UserRepo(db)
        self.tokens = TokenRepo(db)
        self.codes = CodeRepo(db)
        self.challenges = ChallengeRepo(db)
        self.accounts = AccountRepo(db)
        self.files = FileRepo(db)
        self.nodes = NodeRepo(db)
        self.folders = FolderRepo(db)
        self.tasks = TaskRepo(db)
        self.shares = ShareRepo(db)
        self.certs = CertRepo(db)

    @property
    def db(self):
        """Тонкое ядро БД, поверх которого собраны репозитории."""
        return self._db


__all__ = [
    "AccountRepo",
    "BaseRepo",
    "CertRepo",
    "ChallengeRepo",
    "CodeRepo",
    "FileRepo",
    "FolderRepo",
    "NodeRepo",
    "Repos",
    "ShareRepo",
    "TaskRepo",
    "TokenRepo",
    "UserRepo",
]
"""Репозиторий одноразовых кодов: подтверждение e-mail и 2FA-вход.

Два домена в одной связной группе `LoginChallenge` (2FA entry) и
`VerificationCode` (подтверждение e-mail / сброс пароля) — оба живут на
одноразовых кодах с хешем во время жизни. Сессия из общего ядра.
"""

from __future__ import annotations

import datetime as dt

from sqlalchemy import delete, select

from dsc_vfs_solvent.models import LoginChallenge, VerificationCode
from dsc_vfs_solvent.repos.base import BaseRepo


class CodeRepo(BaseRepo):
    """Одноразовые коды подтверждения e-mail."""

    def create(
        self,
        identifier: str,
        code_hash: str,
        purpose: str = "verify_email",
        ttl: int | None = None,
    ) -> VerificationCode:
        """Сохранить одноразовый код (подтверждение e-mail или сброс пароля).

        ttl в секундах берётся из AppSettings (code_ttl_seconds); если не
        задан — используется умолчание 30 минут (для обратной совместимости).
        """
        minutes = dt.timedelta(minutes=30) if ttl is None else dt.timedelta(seconds=ttl)
        with self.session() as s:
            # Гасим старые коды для этого идентификатора и цели.
            s.execute(
                delete(VerificationCode).where(
                    VerificationCode.identifier == identifier,
                    VerificationCode.purpose == purpose,
                )
            )
            code_id = self._insert(
                s,
                VerificationCode(
                    identifier=identifier,
                    code_hash=code_hash,
                    purpose=purpose,
                    expires_at=dt.datetime.now(dt.UTC) + minutes,
                ),
            )
        result = self._get(VerificationCode, code_id)
        if result is None:
            raise RuntimeError("Не удалось сохранить код подтверждения")
        return result

    def verify(
        self, identifier: str, code_hash: str, purpose: str
    ) -> bool:
        """Проверить код (хеш) для идентификатора и цели.

        Код одноразовый: при успешной проверке удаляется.
        """
        now = dt.datetime.now(dt.UTC)
        with self.session() as s:
            code = s.scalar(
                select(VerificationCode).where(
                    VerificationCode.identifier == identifier,
                    VerificationCode.purpose == purpose,
                    VerificationCode.expires_at > now,
                )
            )
            if code is None or code.code_hash != code_hash:
                return False
            s.delete(code)
            return True


class ChallengeRepo(BaseRepo):
    """Одноразовые вызовы 2FA (login challenges)."""

    def create(
        self, challenge_id: str, username: str, code_hash: str, ttl: int
    ) -> LoginChallenge:
        """Сохранить одноразовый вызов 2FA для входа.

        Создаётся на первом шаге входа (/auth/login) после проверки пароля.
        Старые неиспользованные вызовы этого пользователя удаляются.
        """
        with self.session() as s:
            s.execute(
                delete(LoginChallenge).where(LoginChallenge.username == username)
            )
            challenge_id_db = self._insert(
                s,
                LoginChallenge(
                    challenge_id=challenge_id,
                    username=username,
                    code_hash=code_hash,
                    expires_at=dt.datetime.now(dt.UTC)
                    + dt.timedelta(seconds=ttl),
                ),
            )
        result = self._get(LoginChallenge, challenge_id_db)
        if result is None:
            raise RuntimeError("Не удалось сохранить вызов 2FA")
        return result

    def get(self, challenge_id: str, username: str) -> LoginChallenge | None:
        """Найти незахваченный (не истёкший) вызов 2FA по id и e-mail."""
        now = dt.datetime.now(dt.UTC)
        with self.session() as s:
            return s.scalar(
                select(LoginChallenge).where(
                    LoginChallenge.challenge_id == challenge_id,
                    LoginChallenge.username == username,
                    LoginChallenge.expires_at > now,
                )
            )

    def consume(self, challenge_id: str) -> bool:
        """Удалить вызов 2FA (одноразовое использование)."""
        with self.session() as s:
            s.execute(
                delete(LoginChallenge).where(
                    LoginChallenge.challenge_id == challenge_id
                )
            )
        return True
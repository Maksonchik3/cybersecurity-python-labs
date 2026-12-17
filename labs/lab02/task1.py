"""Завдання 1: модель користувача, облікового запису, сеансу та аудиту.

Модуль лише оголошує класи. Демонстрація запускається командою
``python -m labs.lab02.main demo`` і не виконується під час імпорту.

Архітектура:
* наслідування (is-a): ``Admin`` успадковує ``User``;
* композиція (has-a): ``UserAccount`` містить ``User``, ``Session``
  та ``AuditLog``;
* ``AuditRecord`` — незмінний запис журналу на основі ``@dataclass``.
"""

import hashlib
import hmac
import ipaddress
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

PBKDF2_HASH_NAME = "sha256"
PBKDF2_ITERATIONS = 600_000  # рекомендація OWASP для PBKDF2-HMAC-SHA256
SALT_SIZE_BYTES = 16
MIN_PASSWORD_LENGTH = 8
SESSION_TIMEOUT_SEC = 900

# Локальна частина: починається з латинської літери, загалом 3-64
# символи [A-Za-z0-9_]; домен містить принаймні одну крапку.
EMAIL_PATTERN = re.compile(
    r"[A-Za-z][A-Za-z0-9_]{2,63}"
    r"@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}",
    re.ASCII,
)

LOGIN_SUCCESS = "login_success"
LOGIN_FAILURE = "login_failure"
LOGOUT = "logout"
SESSION_TIMEOUT = "session_timeout"


def utc_now() -> datetime:
    """Повернути поточний час UTC з інформацією про часовий пояс."""
    return datetime.now(timezone.utc)


class User:
    """Користувач системи з безпечним зберіганням пароля."""

    def __init__(
        self,
        username: str,
        email: str,
        role: str = "user",
        active: bool = True,
        password: str | None = None,
    ) -> None:
        """Створити користувача; пароль (якщо задано) одразу хешується."""
        if not isinstance(username, str) or not username:
            raise ValueError("username має бути непорожнім рядком")
        self.username = username
        self.email = email  # перевірка через setter
        self.role = role
        self.active = active
        self.__password_hash: bytes | None = None
        self.__password_salt: bytes | None = None
        if password is not None:
            self.set_password(password)

    @property
    def email(self) -> str:
        """Електронна адреса користувача."""
        return self._email

    @email.setter
    def email(self, value: str) -> None:
        """Перевірити формат адреси через re і зберегти її."""
        if not isinstance(value, str) or not EMAIL_PATTERN.fullmatch(value):
            raise ValueError(f"Некоректний email: {value!r}")
        self._email = value

    @staticmethod
    def _derive_key(password: str, salt: bytes) -> bytes:
        """Обчислити PBKDF2-HMAC-SHA256 від пароля з сіллю."""
        return hashlib.pbkdf2_hmac(
            PBKDF2_HASH_NAME,
            password.encode("utf-8"),
            salt,
            PBKDF2_ITERATIONS,
        )

    def set_password(self, password: str) -> None:
        """Згенерувати нову сіль і зберегти лише хеш пароля."""
        if not isinstance(password, str) or len(password) < (
            MIN_PASSWORD_LENGTH
        ):
            raise ValueError(
                f"Пароль має містити щонайменше {MIN_PASSWORD_LENGTH} символів"
            )
        salt = os.urandom(SALT_SIZE_BYTES)
        self.__password_salt = salt
        self.__password_hash = self._derive_key(password, salt)

    def check_password(self, password: str) -> bool:
        """Перевірити пароль із порівнянням за сталий час."""
        if self.__password_hash is None or self.__password_salt is None:
            return False
        if not isinstance(password, str):
            return False
        candidate = self._derive_key(password, self.__password_salt)
        return hmac.compare_digest(candidate, self.__password_hash)

    def deactivate(self) -> None:
        """Заблокувати обліковий запис."""
        self.active = False

    def __str__(self) -> str:
        """Показати дані користувача без пароля, хешу та солі."""
        status = "active" if self.active else "inactive"
        return (
            f"{type(self).__name__} '{self.username}' <{self.email}> "
            f"role={self.role}, {status}"
        )


class Admin(User):
    """Адміністратор: користувач із набором дозволів."""

    def __init__(
        self,
        username: str,
        email: str,
        active: bool = True,
        password: str | None = None,
        permissions: Iterable[str] | None = None,
    ) -> None:
        """Створити адміністратора; типовий набір дозволів порожній."""
        super().__init__(
            username, email, role="admin", active=active, password=password
        )
        self.permissions: set[str] = set()
        for permission in permissions or ():
            self.grant_permission(permission)

    @staticmethod
    def _validate_permission(permission: str) -> str:
        """Перевірити, що дозвіл є непорожнім рядком."""
        if not isinstance(permission, str) or not permission.strip():
            raise ValueError("Дозвіл має бути непорожнім рядком")
        return permission.strip()

    def grant_permission(self, permission: str) -> None:
        """Надати дозвіл."""
        self.permissions.add(self._validate_permission(permission))

    def revoke_permission(self, permission: str) -> bool:
        """Відкликати дозвіл; повертає True, якщо він був наданий."""
        permission = self._validate_permission(permission)
        if permission in self.permissions:
            self.permissions.remove(permission)
            return True
        return False

    def has_permission(self, permission: str) -> bool:
        """Перевірити наявність дозволу."""
        return permission in self.permissions

    def __str__(self) -> str:
        """Показати дані адміністратора разом із правами."""
        rights = ", ".join(sorted(self.permissions)) or "немає"
        return f"{super().__str__()}; permissions: {rights}"


class Session:
    """Сеанс користувача з часом входу та останньої активності (UTC)."""

    def __init__(self, ip: str) -> None:
        """Створити сеанс для коректної IP-адреси."""
        self.ip = str(ipaddress.ip_address(ip))  # ValueError, якщо IP хибна
        now = utc_now()
        self.login_time: datetime = now
        self.last_activity: datetime = now

    def touch(self) -> None:
        """Оновити час останньої активності."""
        self.last_activity = utc_now()

    def is_active(self, timeout_sec: int) -> bool:
        """Перевірити, чи не минув тайм-аут бездіяльності."""
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, int):
            raise TypeError("timeout_sec має бути цілим числом")
        if timeout_sec <= 0:
            raise ValueError("timeout_sec має бути додатним")
        idle = utc_now() - self.last_activity
        return idle < timedelta(seconds=timeout_sec)

    def __str__(self) -> str:
        """Показати IP та час сеансу."""
        return (
            f"Session(ip={self.ip}, login={self.login_time:%H:%M:%S} UTC, "
            f"last_activity={self.last_activity:%H:%M:%S} UTC)"
        )


@dataclass(frozen=True)
class AuditRecord:
    """Незмінний запис журналу аудиту."""

    timestamp: datetime
    username: str
    action: str

    def __str__(self) -> str:
        """Форматувати запис для виводу."""
        time = self.timestamp.strftime("%Y-%m-%d %H:%M:%S %Z")
        return f"[{time}] {self.username}: {self.action}"


class AuditLog:
    """Журнал подій безпеки (без паролів і секретів)."""

    def __init__(self) -> None:
        """Створити порожній журнал."""
        self._records: list[AuditRecord] = []

    def add_log(self, username: str, action: str) -> AuditRecord:
        """Додати подію з поточним часом UTC."""
        record = AuditRecord(utc_now(), username, action)
        self._records.append(record)
        return record

    @property
    def records(self) -> tuple[AuditRecord, ...]:
        """Копія записів лише для читання."""
        return tuple(self._records)

    def show_all(self) -> None:
        """Вивести всі записи журналу."""
        if not self._records:
            print("  (журнал порожній)")
        for record in self._records:
            print(f"  {record}")

    def __len__(self) -> int:
        """Повернути кількість записів."""
        return len(self._records)


class UserAccount:
    """Обліковий запис: композиція User, Session та AuditLog."""

    _READABLE_KEYS = (
        "user",
        "session",
        "audit_log",
        "username",
        "email",
        "role",
        "active",
    )
    _WRITABLE_TYPES: dict[str, type] = {
        "user": User,
        "audit_log": AuditLog,
        "email": str,
        "role": str,
        "active": bool,
    }

    def __init__(
        self,
        user: User,
        session: Session | None = None,
        audit_log: AuditLog | None = None,
    ) -> None:
        """Об'єднати користувача, сеанс і журнал в одному обліковому записі."""
        if not isinstance(user, User):
            raise TypeError("user має бути екземпляром User")
        self.user = user
        self.session = session
        self.audit_log = audit_log if audit_log is not None else AuditLog()

    def login(self, username: str, password: str, ip: str) -> bool:
        """Автентифікувати користувача та створити сеанс лише після успіху."""
        ipaddress.ip_address(ip)  # некоректна IP-адреса -> ValueError
        password_ok = self.user.check_password(password)
        if (
            username != self.user.username
            or not self.user.active
            or not password_ok
        ):
            self.audit_log.add_log(username, LOGIN_FAILURE)
            return False
        self.session = Session(ip)
        self.session.touch()
        self.audit_log.add_log(username, LOGIN_SUCCESS)
        return True

    def is_authenticated(self) -> bool:
        """Перевірити сеанс; прострочений сеанс завершується."""
        if self.session is None:
            return False
        if self.session.is_active(SESSION_TIMEOUT_SEC):
            return True
        self.audit_log.add_log(self.user.username, SESSION_TIMEOUT)
        self.session = None
        return False

    def logout(self) -> bool:
        """Завершити сеанс і зафіксувати подію; False, якщо сеансу немає."""
        if self.session is None:
            return False
        self.session = None
        self.audit_log.add_log(self.user.username, LOGOUT)
        return True

    def __getitem__(self, key: str):
        """Прочитати дозволений атрибут: account["user"], account["email"]."""
        if key not in self._READABLE_KEYS:
            raise KeyError(f"Ключ {key!r} недоступний")
        if key in ("user", "session", "audit_log"):
            return getattr(self, key)
        return getattr(self.user, key)

    def __setitem__(self, key: str, value) -> None:
        """Змінити дозволений атрибут із перевіркою типу значення."""
        if key not in self._WRITABLE_TYPES:
            raise KeyError(f"Ключ {key!r} не можна змінювати")
        expected = self._WRITABLE_TYPES[key]
        if not isinstance(value, expected):
            raise TypeError(
                f"{key!r} очікує {expected.__name__}, "
                f"отримано {type(value).__name__}"
            )
        if key == "user":
            self.user = value
            self.session = None  # сеанс не переходить до іншого користувача
        elif key == "audit_log":
            self.audit_log = value
        else:
            setattr(self.user, key, value)

    def __str__(self) -> str:
        """Показати користувача та стан сеансу."""
        state = "немає сеансу" if self.session is None else str(self.session)
        return f"UserAccount({self.user}; {state})"

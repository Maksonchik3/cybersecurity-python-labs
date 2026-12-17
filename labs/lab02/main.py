"""Точка входу ЛР №2: команди demo (Завдання 1) та analyze (Завдання 2).

Запуск з кореня репозиторію:
    python -m labs.lab02.main demo
    python -m labs.lab02.main analyze \
        --certs-data labs/lab02/data/data_v10/certificates.json
"""

import argparse
import sys
from datetime import timedelta

from labs.lab02 import task2
from labs.lab02.task1 import (
    SESSION_TIMEOUT_SEC,
    Admin,
    AuditLog,
    Session,
    User,
    UserAccount,
)
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

MIN_VARIANT = 1
MAX_VARIANT = 15


def section(title: str) -> None:
    """Вивести заголовок розділу демонстрації."""
    print(f"\n--- {title} ---")


def demo_users() -> tuple[User, Admin]:
    """Створити звичайного користувача й адміністратора."""
    section("1. Створення користувачів")
    analyst = User(
        "m_khreptyk",
        "m_khreptyk@kb202.example.com",
        role="analyst",
        password="Analyst#2026",
    )
    admin = Admin(
        "sec_admin",
        "sec_admin@kb202.example.com",
        password="Adm1n!Strong",
        permissions=["users:read"],
    )
    print(analyst)
    print(admin)
    print(
        "Атрибут __password_hash ззовні недоступний:",
        not hasattr(analyst, "__password_hash"),
    )
    return analyst, admin


def demo_login(account: UserAccount) -> None:
    """Показати невдалий і успішний вхід."""
    section("2. Невдалий та успішний вхід")
    ok = account.login("m_khreptyk", "wrong-password", "192.168.10.15")
    print(f"Вхід з неправильним паролем: {ok}")
    print(f"Автентифіковано: {account.is_authenticated()}")
    ok = account.login("m_khreptyk", "Analyst#2026", "192.168.10.15")
    print(f"Вхід з правильним паролем: {ok}")
    print(f"Автентифіковано: {account.is_authenticated()}")
    print(account["session"])


def demo_email(account: UserAccount) -> None:
    """Показати зміну email із валідацією через property та ключі."""
    section("3. Зміна email із валідацією")
    account["email"] = "maksym_kh@kb202.example.com"
    print(f"Новий email: {account['email']}")
    for bad_email in ("1user@example.com", "ab@example.com", "user@local"):
        try:
            account.user.email = bad_email
        except ValueError as error:
            print(f"ValueError: {error}")


def demo_item_access(account: UserAccount) -> None:
    """Показати __getitem__/__setitem__ і захист хешу пароля."""
    section("4. Доступ через account[key]")
    print(f'account["user"] -> {account["user"]}')
    print(f'account["role"] -> {account["role"]}')
    attempts = (
        ("password_hash", None),
        ("_User__password_hash", None),
        ("active", "yes"),
    )
    for key, value in attempts:
        try:
            if value is None:
                _ = account[key]  # очікуємо KeyError
            else:
                account[key] = value
        except (KeyError, TypeError) as error:
            print(f"{type(error).__name__}: {error}")


def demo_admin(admin: Admin) -> None:
    """Показати керування правами адміністратора."""
    section("5. Права адміністратора")
    admin.grant_permission("users:manage")
    admin.grant_permission("audit:read")
    print(f"Після надання прав: {admin}")
    print(
        f"has_permission('audit:read'): {admin.has_permission('audit:read')}"
    )
    removed = admin.revoke_permission("users:manage")
    print(f"revoke_permission('users:manage'): {removed}")
    print(
        f"has_permission('users:manage'): "
        f"{admin.has_permission('users:manage')}"
    )
    print(admin)


def demo_timeout(account: UserAccount) -> None:
    """Імітувати бездіяльність, довшу за SESSION_TIMEOUT_SEC."""
    section("6. Завершення сеансу за тайм-аутом")
    idle = timedelta(seconds=SESSION_TIMEOUT_SEC + 60)
    account["session"].last_activity -= idle
    print(f"Імітуємо бездіяльність {idle} (тайм-аут {SESSION_TIMEOUT_SEC} с)")
    print(f"Автентифіковано: {account.is_authenticated()}")
    print(f"Сеанс після перевірки: {account['session']}")
    try:
        Session("10.0.0.1").is_active(0)
    except ValueError as error:
        print(f"ValueError: {error}")


def demo_logout(account: UserAccount, admin: Admin, log: AuditLog) -> None:
    """Показати вихід із системи та вхід вимкненого користувача."""
    section("7. Вихід із системи та заблокований користувач")
    account.login("m_khreptyk", "Analyst#2026", "192.168.10.15")
    print(f"Повторний вхід, автентифіковано: {account.is_authenticated()}")
    print(f"logout(): {account.logout()}")
    print(f"Автентифіковано: {account.is_authenticated()}")

    admin_account = UserAccount(admin, audit_log=log)
    admin.deactivate()
    ok = admin_account.login("sec_admin", "Adm1n!Strong", "10.0.0.5")
    print(f"Вхід деактивованого адміністратора: {ok}")


def run_demo() -> None:
    """Сценарій демонстрації Завдання 1."""
    print("=== Завдання 1. Користувачі, сеанси та аудит ===")
    analyst, admin = demo_users()
    log = AuditLog()
    account = UserAccount(analyst, audit_log=log)
    demo_login(account)
    demo_email(account)
    demo_item_access(account)
    demo_admin(admin)
    demo_timeout(account)
    demo_logout(account, admin, log)
    section("8. Журнал аудиту (AuditLog.show_all)")
    log.show_all()


def build_parser() -> argparse.ArgumentParser:
    """Створити парсер з підкомандами demo та analyze."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.main",
        description="ЛР №2: ООП-модель користувачів і монітор SSL/TLS "
        "сертифікатів (варіант 10)",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="демонстрація класів Завдання 1")
    analyze = commands.add_parser(
        "analyze", help="аналіз сертифікатів (Завдання 2)"
    )
    task2.add_arguments(analyze)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Розібрати аргументи та виконати обрану команду."""
    if not MIN_VARIANT <= VARIANT_NUMBER <= MAX_VARIANT:
        print(f"VARIANT_NUMBER має бути від {MIN_VARIANT} до {MAX_VARIANT}")
        return 1
    args = build_parser().parse_args(argv)
    print(f"{STUDENT_NAME}, {GROUP_NAME}, варіант {VARIANT_NUMBER}")
    if args.command == "demo":
        run_demo()
        return 0
    return task2.run(args)


if __name__ == "__main__":
    sys.exit(main())

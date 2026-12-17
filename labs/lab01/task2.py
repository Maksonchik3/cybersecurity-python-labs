"""Завдання 2: багаторівнева система контролю доступу (варіант 10)."""

from shared.student import VARIANT_NUMBER

# Вхідні дані варіанта 10
USERS = {
    "iot_specialist": {
        "role": "iot_security",
        "clearance": 3,
        "department": "IoT",
        "active": True,
    },
    "mobile_analyst": {
        "role": "mobile_security",
        "clearance": 3,
        "department": "Mobile",
        "active": True,
    },
    "web_developer": {
        "role": "web_developer",
        "clearance": 2,
        "department": "Web",
        "active": True,
    },
    "api_consumer": {
        "role": "api_user",
        "clearance": 2,
        "department": "Integration",
        "active": True,
    },
    "demo_account": {
        "role": "demonstration",
        "clearance": 1,
        "department": "Demo",
        "active": False,
    },
}
RESOURCES = [
    ("iot_firmware", 3),
    ("mobile_policies", 3),
    ("web_applications", 2),
    ("api_gateway", 2),
    ("device_certificates", 3),
    ("app_store", 1),
    ("vulnerability_database", 3),
    ("device_management", 3),
    ("integration_docs", 2),
    ("demo_content", 1),
]
SECURITY_LEVELS = ("Consumer", "Business", "Enterprise", "Critical Systems")
BLOCKED_USERS = {"demo_account", "compromised_device", "malicious_app"}

ALLOW = "ALLOW"
DENY = "DENY"


def level_name(level: int, levels: tuple[str, ...] = SECURITY_LEVELS) -> str:
    """Повернути текстову назву числового рівня безпеки (від 1)."""
    if not 1 <= level <= len(levels):
        raise ValueError(f"Невідомий рівень безпеки: {level}")
    return levels[level - 1]


def check_access(
    username: str,
    resource_level: int,
    users: dict = USERS,
    blocked: set[str] = BLOCKED_USERS,
) -> tuple[str, str]:
    """Перевірити доступ користувача до ресурсу заданого рівня.

    Повертає пару (рішення, причина). Для ALLOW причина порожня.
    Перевірки виконуються в порядку, визначеному завданням.
    """
    user = users.get(username)
    if user is None:
        return DENY, "User not found"
    if username in blocked:
        return DENY, "User is blocked"
    if not user["active"]:
        return DENY, "Account inactive"
    if user["clearance"] >= resource_level:
        return ALLOW, ""
    return DENY, "Insufficient clearance"


def format_decision(
    username: str, resource: str, decision: str, reason: str
) -> str:
    """Сформувати рядок результату перевірки доступу."""
    line = f"user={username} resource={resource} -> {decision}"
    return f"{line} ({reason})" if reason else line


def print_resources() -> None:
    """Вивести список ресурсів із текстовими рівнями безпеки."""
    print("Ресурси системи:")
    for name, level in RESOURCES:
        print(f"  {name:<24} рівень {level} -> {level_name(level)}")


def users_to_check() -> list[str]:
    """Сформувати список облікових записів для перевірки.

    До користувачів системи додаються заблоковані імена, яких немає
    у словнику, щоб продемонструвати відповідь "User not found".
    """
    missing_blocked = sorted(BLOCKED_USERS - USERS.keys())
    return list(USERS) + missing_blocked


def main() -> None:
    """Вивести ресурси та перевірити доступ кожного користувача."""
    print("=== Завдання 2. Система контролю доступу ===")
    print(f"Варіант: {VARIANT_NUMBER}")
    print_resources()

    print("\nРезультати перевірки доступу:")
    allowed = 0
    total = 0
    for username in users_to_check():
        for resource, level in RESOURCES:
            decision, reason = check_access(username, level)
            print(format_decision(username, resource, decision, reason))
            allowed += decision == ALLOW
            total += 1
        print()
    print(
        f"Усього перевірок: {total}; ALLOW: {allowed}; DENY: {total - allowed}"
    )


if __name__ == "__main__":
    main()

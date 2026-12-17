"""Завдання 3: хешування, CSV-база користувачів та JSON-логування.

Варіант 10: алгоритм sha3_384, мінімальна довжина пароля — 10 символів.
"""

import csv
import functools
import hashlib
import hmac
import json
from datetime import datetime
from pathlib import Path

from shared.student import VARIANT_NUMBER

HASH_ALGORITHM = "sha3_384"
MIN_PASSWORD_LENGTH = 10
SALT_LENGTH = 5
PERSONAL_SALT = str(VARIANT_NUMBER).zfill(SALT_LENGTH)  # "00010"

DATA_DIR = Path(__file__).resolve().parent / "data"
USERS_CSV = DATA_DIR / "users.csv"
LOG_JSON = DATA_DIR / "log.json"
CSV_HEADER = ("login", "password_hash")
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"

# Навчальні облікові записи (не реальні паролі)
users_to_register = (
    ("iot_specialist", "Firmware#2026"),
    ("mobile_analyst", "AndroidSec!77"),
    ("web_developer", "Xss-Filter-42"),
    ("api_consumer", "TokenRotate@9"),
    ("demo_account", "DemoOnly2026!"),
    ("soc_operator", "NightShift#21"),
    ("pentester", "Burp&Coffee33"),
    ("crypto_admin", "Sha3_384Rocks"),
    ("network_eng", "Vlan_Segment5"),
    ("auditor", "Iso27001Check"),
)

# База користувачів, зчитана з CSV: список пар (логін, хеш)
users_db: list[tuple[str, str]] = []


class ValidationError(Exception):
    """Пароль не відповідає політиці (наприклад, закороткий)."""


def generate_hash(password: str, salt: str = "00000") -> str:
    """Повернути hex-хеш sha3_384 від конкатенації пароля та солі.

    Raises:
        ValueError: пароль або сіль порожні (None або "").
        ValidationError: пароль коротший за MIN_PASSWORD_LENGTH.

    """
    if not password or not salt:
        raise ValueError("Пароль і сіль не можуть бути порожніми")
    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            f"Пароль має містити щонайменше {MIN_PASSWORD_LENGTH} символів"
        )
    data = (password + salt).encode("utf-8")
    return hashlib.new(HASH_ALGORITHM, data).hexdigest()


def create_user(username: str, password: str) -> tuple[str, str]:
    """Створити запис користувача з хешем пароля та персональною сіллю."""
    if not username:
        raise ValueError("Логін не може бути порожнім")
    return username, generate_hash(password, PERSONAL_SALT)


def create_users(users_list) -> int:
    """Записати користувачів у CSV-файл і повернути кількість записів.

    Записи з некоректними паролями пропускаються з повідомленням.
    Каталог data створюється автоматично.
    """
    records = []
    for username, password in users_list:
        try:
            records.append(create_user(username, password))
        except (ValidationError, ValueError) as error:
            print(f"[SKIP] {username!r}: {error}")

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    with USERS_CSV.open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(CSV_HEADER)
        writer.writerows(records)
    return len(records)


def load_users_db() -> list[tuple[str, str]]:
    """Зчитати CSV-файл у список users_db і повернути його."""
    with USERS_CSV.open(newline="", encoding="utf-8") as file:
        reader = csv.DictReader(file)
        loaded = [(row["login"], row["password_hash"]) for row in reader]
    users_db[:] = loaded
    return users_db


def print_users_db(db: list[tuple[str, str]], hash_width: int = 48) -> None:
    """Вивести базу користувачів у вигляді таблиці (хеш скорочено)."""
    header = f"{'№':>2} | {'Логін':<15} | Хеш пароля ({HASH_ALGORITHM})"
    print(header)
    print("-" * (len(header) + hash_width - 20))
    for number, (login_name, password_hash) in enumerate(db, start=1):
        short_hash = password_hash[:hash_width] + "..."
        print(f"{number:>2} | {login_name:<15} | {short_hash}")


def _write_log_entry(entry: dict) -> None:
    """Додати подію до JSON-журналу (список об'єктів)."""
    events = []
    if LOG_JSON.exists():
        try:
            events = json.loads(LOG_JSON.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            events = []  # пошкоджений журнал починаємо заново
    events.append(entry)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    LOG_JSON.write_text(
        json.dumps(events, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def _safe_arguments(args: tuple, kwargs: dict) -> tuple[list, dict]:
    """Замінити пароль у аргументах на маску перед записом у журнал."""
    safe_args = [args[0], "***"] if len(args) > 1 else list(args)
    safe_kwargs = {
        key: "***" if key == "password" else value
        for key, value in kwargs.items()
    }
    return safe_args, safe_kwargs


def log_event(func):
    """Записувати кожну спробу входу у файл log.json.

    Пароль у журнал не потрапляє: його значення замінюється на "***".
    Якщо функція згенерувала виняток, спроба фіксується як failure,
    а виняток передається далі.
    """

    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        username = args[0] if args else kwargs.get("username", "")
        success = False
        try:
            success = func(*args, **kwargs)
            return success
        finally:
            safe_args, safe_kwargs = _safe_arguments(args, kwargs)
            _write_log_entry(
                {
                    "event": func.__name__,
                    "user": username,
                    "result": "success" if success else "failure",
                    "timestamp": datetime.now().strftime(TIMESTAMP_FORMAT),
                    "args": safe_args,
                    "kwargs": safe_kwargs,
                }
            )

    return wrapper


@log_event
def login(username: str, password: str) -> bool:
    """Перевірити логін і пароль за базою users_db.

    Raises:
        ValueError: логін або пароль порожні.

    """
    if not username or not password:
        raise ValueError("Логін і пароль не можуть бути порожніми")
    stored_hash = dict(users_db).get(username)
    if stored_hash is None:
        return False
    try:
        candidate = generate_hash(password, PERSONAL_SALT)
    except ValidationError:
        return False  # закороткий пароль не може збігтися з базою
    return hmac.compare_digest(candidate, stored_hash)


def demo_hash_errors() -> None:
    """Показати обробку ValueError та ValidationError у generate_hash."""
    print("\nПеревірка винятків generate_hash():")
    for password, salt in (
        ("short", PERSONAL_SALT),
        ("", PERSONAL_SALT),
        ("LongEnough123", ""),
    ):
        try:
            generate_hash(password, salt)
        except ValidationError as error:
            print(f"  ValidationError для {password!r}: {error}")
        except ValueError as error:
            print(f"  ValueError для ({password!r}, {salt!r}): {error}")


def demo_logins() -> None:
    """Виконати кілька спроб входу, зокрема некоректних."""
    attempts = (
        ("iot_specialist", "Firmware#2026"),
        ("iot_specialist", "WrongPassword1"),
        ("unknown_user", "Whatever12345"),
        ("auditor", "short"),
        ("auditor", ""),
    )
    print("\nСпроби входу:")
    for username, password in attempts:
        shown = "<порожній>" if not password else "********"
        try:
            result = login(username, password)
        except ValueError as error:
            print(
                f"  {username:<15} пароль={shown:<15} -> ValueError: {error}"
            )
            continue
        status = "SUCCESS" if result else "FAILURE"
        print(f"  {username:<15} пароль={shown:<15} -> {status}")


def main() -> None:
    """Запустити реєстрацію, читання бази, автентифікацію та логування."""
    print("=== Завдання 3. Хешування, CSV-база та JSON-логування ===")
    print(
        f"Алгоритм: {HASH_ALGORITHM}; мінімальна довжина: "
        f"{MIN_PASSWORD_LENGTH}; персональна сіль: {PERSONAL_SALT!r}"
    )
    try:
        demo_hash_errors()
        count = create_users(users_to_register)
        print(f"\nЗаписано {count} користувачів у {USERS_CSV.name}\n")
        print_users_db(load_users_db())
        demo_logins()
        print(f"\nЖурнал подій: {LOG_JSON.name}")
    except FileNotFoundError as error:
        print(f"[ERROR] Файл не знайдено: {error.filename}")
    except PermissionError as error:
        print(f"[ERROR] Немає доступу до файлу: {error.filename}")
    except ValidationError as error:
        print(f"[ERROR] Помилка валідації: {error}")
    except ValueError as error:
        print(f"[ERROR] Некоректне значення: {error}")
    except OSError as error:  # IOError — псевдонім OSError у Python 3
        print(f"[ERROR] Помилка введення/виведення: {error}")


if __name__ == "__main__":
    main()

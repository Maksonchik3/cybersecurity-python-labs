"""Завдання 1: комплексний аналізатор надійності паролів (варіант 10).

Алгоритм оцінювання (у порядку перевірки):

* Заборонений — пароль є у forbidden_passwords (без урахування регістру)
  або коротший за min_length.
* Слабкий — пароль не заборонений, але містить символи лише однієї
  групи (цифри, великі, малі літери або спецсимволи).
* Середній — пароль має достатню довжину і символи кількох груп, але
  виконує не всі обов'язкові критерії (цифра, велика літера, спецсимвол).
* Сильний — виконано всі критерії, але довжина менша за min_length + 4
  або пароль повторюється у списку.
* Дуже сильний — виконано всі критерії, довжина не менша за
  min_length + 4 і пароль унікальний у списку.
"""

import random
from collections import Counter

from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

# Вхідні дані варіанта 10
PASSWORDS = [
    "S0cial@Engineer",
    "basic",
    "Phish1ng@D3tect",
    "client",
    "Ransomwar3@Protect",
    "general",
    "Zero@D4y",
    "generic",
    "Bug@B0unty",
    "standard123",
]
CRITERIA = {
    "min_length": 11,
    "require_digits": True,
    "require_upper": True,
    "require_special": True,
}
FORBIDDEN_PASSWORDS = {
    "basic",
    "client",
    "general",
    "generic",
    "standard123",
    "guest",
}

DUPLICATES_COUNT = 3
VERY_STRONG_EXTRA_LENGTH = 4

FORBIDDEN = "Заборонений"
WEAK = "Слабкий"
MEDIUM = "Середній"
STRONG = "Сильний"
VERY_STRONG = "Дуже сильний"
RATING_ORDER = (FORBIDDEN, WEAK, MEDIUM, STRONG, VERY_STRONG)

# Відповідність ключів критеріїв групам символів
CRITERIA_GROUPS = {
    "require_digits": "digits",
    "require_upper": "upper",
    "require_special": "special",
}


def add_duplicates(
    passwords: list[str], count: int = DUPLICATES_COUNT
) -> tuple[list[str], list[int]]:
    """Додати в кінець списку дублікати паролів із випадковими індексами.

    Повертає новий список і використані індекси; вихідний список
    не змінюється.
    """
    indices = random.sample(range(len(passwords)), count)
    duplicates = [passwords[index] for index in indices]
    return passwords + duplicates, indices


def character_groups(password: str) -> dict[str, bool]:
    """Визначити, які групи символів присутні в паролі."""
    return {
        "digits": any(char.isdigit() for char in password),
        "upper": any(char.isupper() for char in password),
        "lower": any(char.islower() for char in password),
        "special": any(not char.isalnum() for char in password),
    }


def required_groups(criteria: dict) -> list[str]:
    """Повернути список груп символів, обов'язкових за критеріями."""
    return [
        group
        for key, group in CRITERIA_GROUPS.items()
        if criteria.get(key, False)
    ]


def rate_password(
    password: str,
    all_passwords: list[str],
    criteria: dict,
    forbidden: set[str],
) -> str:
    """Оцінити надійність одного пароля за алгоритмом із завдання."""
    min_length = criteria["min_length"]
    forbidden_lower = {item.lower() for item in forbidden}
    if password.lower() in forbidden_lower or len(password) < min_length:
        return FORBIDDEN

    groups = character_groups(password)
    meets_all = all(groups[group] for group in required_groups(criteria))
    if not meets_all:
        return MEDIUM if sum(groups.values()) >= 2 else WEAK

    is_long = len(password) >= min_length + VERY_STRONG_EXTRA_LENGTH
    is_unique = all_passwords.count(password) == 1
    return VERY_STRONG if is_long and is_unique else STRONG


def analyze_passwords(
    passwords: list[str], criteria: dict, forbidden: set[str]
) -> list[dict]:
    """Проаналізувати всі паролі та повернути рядки результату."""
    results = []
    for number, password in enumerate(passwords, start=1):
        groups = character_groups(password)
        results.append(
            {
                "number": number,
                "password": password,
                "length": len(password),
                "groups": groups,
                "repeats": passwords.count(password),
                "rating": rate_password(
                    password, passwords, criteria, forbidden
                ),
            }
        )
    return results


def _mark(flag: bool) -> str:
    """Перетворити логічне значення на позначку для таблиці."""
    return "+" if flag else "-"


def print_results(results: list[dict]) -> None:
    """Вивести результати аналізу у вигляді таблиці."""
    header = (
        f"{'№':>3} | {'Пароль':<20} | {'Довж.':>5} | {'Цифри':^5} | "
        f"{'Великі':^6} | {'Малі':^4} | {'Спец.':^5} | {'Повт.':>5} | "
        "Оцінка"
    )
    print(header)
    print("-" * len(header))
    for row in results:
        groups = row["groups"]
        print(
            f"{row['number']:>3} | {row['password']:<20} | "
            f"{row['length']:>5} | {_mark(groups['digits']):^5} | "
            f"{_mark(groups['upper']):^6} | {_mark(groups['lower']):^4} | "
            f"{_mark(groups['special']):^5} | {row['repeats']:>5} | "
            f"{row['rating']}"
        )


def print_summary(results: list[dict]) -> None:
    """Вивести кількість паролів у кожній категорії."""
    counts = Counter(row["rating"] for row in results)
    print("\nПідсумок за категоріями:")
    for rating in RATING_ORDER:
        print(f"  {rating:<13}: {counts.get(rating, 0)}")


def demo_other_categories() -> None:
    """Показати категорії, яких немає серед паролів варіанта.

    У вхідних даних варіанта 10 є лише заборонені та дуже сильні
    паролі, тому для перевірки алгоритму оцінюються додаткові приклади.
    """
    samples = ["onlylowercase", "lowercase12345", "Abcdef1@ghij"]
    print("\nДодаткова перевірка алгоритму (поза даними варіанта):")
    for password in samples:
        rating = rate_password(
            password, samples, CRITERIA, FORBIDDEN_PASSWORDS
        )
        print(f"  {password:<16} -> {rating}")


def main() -> None:
    """Запустити аналізатор паролів для свого варіанта."""
    print("=== Завдання 1. Аналізатор надійності паролів ===")
    print(f"Студент: {STUDENT_NAME}, група {GROUP_NAME}")
    print(f"Варіант: {VARIANT_NUMBER}")
    print(f"Критерії: {CRITERIA}")

    passwords, indices = add_duplicates(PASSWORDS)
    duplicated = [PASSWORDS[index] for index in indices]
    print(f"Випадкові індекси для дублювання: {indices} -> {duplicated}")
    print(f"Усього паролів для аналізу: {len(passwords)}\n")

    results = analyze_passwords(passwords, CRITERIA, FORBIDDEN_PASSWORDS)
    print_results(results)
    print_summary(results)
    demo_other_categories()


if __name__ == "__main__":
    main()

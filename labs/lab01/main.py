"""Головний файл ЛР №1: послідовно запускає всі три завдання.

Запуск з кореня репозиторію:
    python -m labs.lab01.main
"""

from labs.lab01 import task1, task2, task3
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

SEPARATOR = "=" * 72


def main() -> None:
    """Вивести дані студента та виконати завдання 1-3."""
    print(SEPARATOR)
    print("Лабораторна робота №1")
    print(
        f"Студент: {STUDENT_NAME} | Група: {GROUP_NAME} | "
        f"Варіант: {VARIANT_NUMBER}"
    )
    print(SEPARATOR)
    for task in (task1, task2, task3):
        print()
        task.main()
        print()
        print(SEPARATOR)


if __name__ == "__main__":
    main()

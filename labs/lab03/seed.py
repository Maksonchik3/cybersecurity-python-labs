"""Початкове заповнення бази навчальними даними з JSON."""

import sqlite3
import sys
from pathlib import Path

from pydantic import ValidationError

from labs.lab03 import repository
from labs.lab03.database import BASE_DIR, initialize_database
from labs.lab03.schemas import SeedData

SEED_PATH = BASE_DIR / "data" / "seed.json"


def load_seed(path: Path = SEED_PATH) -> SeedData:
    """Прочитати JSON і перевірити структуру та значення."""
    return SeedData.model_validate_json(path.read_bytes())


def describe_validation_error(error: ValidationError) -> str:
    """Скласти коротке пояснення першої помилки у файлі даних."""
    first = error.errors()[0]
    place = ".".join(str(part) for part in first["loc"]) or "файл"
    return f"{place}: {first['msg']}"


def main() -> int:
    """Створити таблиці та заповнити порожню базу."""
    try:
        seed = load_seed()
        initialize_database()
        created = repository.seed_database(
            [item.model_dump() for item in seed.categories],
            [item.model_dump() for item in seed.records],
        )
    except ValidationError as error:
        reason = describe_validation_error(error)
        print(f"Некоректний seed.json — {reason}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"Не вдалося прочитати файл: {error}", file=sys.stderr)
        return 1
    except repository.RepositoryError as error:
        print(f"Усі зміни скасовано: {error}", file=sys.stderr)
        return 1
    except sqlite3.Error as error:
        print(f"Помилка бази, зміни скасовано: {error}", file=sys.stderr)
        return 1
    if not created:
        print("База вже містить дані. Зміни не внесено.")
        return 0
    print(
        f"Додано категорій: {len(seed.categories)}, "
        f"записів: {len(seed.records)}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

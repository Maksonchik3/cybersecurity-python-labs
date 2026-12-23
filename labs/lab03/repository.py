"""Шар доступу до даних: параметризовані SQL-запити.

Модуль не залежить від FastAPI. Очікувані порушення він повідомляє власними
винятками, а API перетворює їх на HTTP-відповіді.
"""

import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing, contextmanager
from typing import Any

from labs.lab03.database import get_connection

Row = dict[str, Any]

SELECT_RECORDS = """
    SELECT r.id, r.code, r.title, r.category_id,
           c.name AS category_name, r.value, r.status
    FROM records AS r
    JOIN categories AS c ON c.id = r.category_id
"""
INSERT_RECORD = """
    INSERT INTO records (code, title, category_id, value, status)
    VALUES (:code, :title, :category_id, :value, :status)
"""
UPDATE_RECORD = """
    UPDATE records
    SET code = :code, title = :title, category_id = :category_id,
        value = :value, status = :status
    WHERE id = :id
"""


class RepositoryError(Exception):
    """Базовий клас очікуваних помилок шару даних."""


class NotFoundError(RepositoryError):
    """Запис або категорія не існує."""


class ConflictError(RepositoryError):
    """Дублікат унікального значення або непорожня категорія."""


class InvalidDataError(RepositoryError):
    """Дані порушують обмеження CHECK таблиці."""


@contextmanager
def _session() -> Iterator[sqlite3.Connection]:
    """Відкрити з'єднання на одну операцію та закрити його після неї."""
    with closing(get_connection()) as connection:
        connection.row_factory = sqlite3.Row
        yield connection


@contextmanager
def _transaction() -> Iterator[sqlite3.Connection]:
    """Виконати зміни в одній транзакції: усі зберегти або всі скасувати."""
    try:
        with _session() as connection, connection:
            yield connection
    except sqlite3.IntegrityError as error:
        raise _translate(error) from error


def _translate(error: sqlite3.IntegrityError) -> RepositoryError:
    """Перетворити порушення обмеження SQLite на помилку шару даних."""
    if error.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_UNIQUE:
        return ConflictError("Таке унікальне значення вже існує")
    if error.sqlite_errorcode == sqlite3.SQLITE_CONSTRAINT_FOREIGNKEY:
        return NotFoundError("Категорію не знайдено")
    return InvalidDataError("Дані порушують обмеження бази")


def _require_category(
    connection: sqlite3.Connection, category_id: int
) -> None:
    """Перевірити, що категорія існує."""
    row = connection.execute(
        "SELECT 1 FROM categories WHERE id = ?", (category_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Категорію {category_id} не знайдено")


def _select_record(connection: sqlite3.Connection, record_id: int) -> Row:
    """Прочитати запис у межах відкритого з'єднання."""
    row = connection.execute(
        SELECT_RECORDS + " WHERE r.id = ?", (record_id,)
    ).fetchone()
    if row is None:
        raise NotFoundError(f"Запис {record_id} не знайдено")
    return dict(row)


def create_category(name: str) -> Row:
    """Створити категорію."""
    with _transaction() as connection:
        cursor = connection.execute(
            "INSERT INTO categories (name) VALUES (?)", (name,)
        )
        return {"id": cursor.lastrowid, "name": name}


def list_categories() -> list[Row]:
    """Повернути категорії за зростанням id."""
    with _session() as connection:
        rows = connection.execute(
            "SELECT id, name FROM categories ORDER BY id"
        ).fetchall()
    return [dict(row) for row in rows]


def delete_category(category_id: int) -> None:
    """Видалити порожню категорію."""
    with _transaction() as connection:
        _require_category(connection, category_id)
        used = connection.execute(
            "SELECT 1 FROM records WHERE category_id = ? LIMIT 1",
            (category_id,),
        ).fetchone()
        if used is not None:
            raise ConflictError("Категорія містить записи")
        connection.execute(
            "DELETE FROM categories WHERE id = ?", (category_id,)
        )


def create_record(data: Mapping[str, Any]) -> Row:
    """Додати один запис."""
    return create_records([data])[0]


def create_records(items: Iterable[Mapping[str, Any]]) -> list[Row]:
    """Додати пакет записів однією транзакцією."""
    items = list(items)
    with _transaction() as connection:
        for category_id in dict.fromkeys(i["category_id"] for i in items):
            _require_category(connection, category_id)
        created = []
        for item in items:
            cursor = connection.execute(INSERT_RECORD, item)
            created.append(_select_record(connection, cursor.lastrowid))
        return created


def get_record(record_id: int) -> Row:
    """Отримати запис за id."""
    with _session() as connection:
        return _select_record(connection, record_id)


def list_records(
    *,
    category_id: int | None = None,
    status: str | None = None,
    min_value: float | None = None,
    q: str | None = None,
    limit: int = 20,
    offset: int = 0,
) -> list[Row]:
    """Повернути сторінку записів, які відповідають усім фільтрам."""
    # SQL-фрагменти сталі; введені значення йдуть лише в parameters.
    filters = (
        ("r.category_id = ?", category_id),
        ("r.status = ?", status),
        ("r.value >= ?", min_value),
        ("instr(r.title, ?) > 0", q),
    )
    active = [(sql, value) for sql, value in filters if value is not None]
    query = SELECT_RECORDS
    if active:
        query += " WHERE " + " AND ".join(sql for sql, _ in active)
    query += " ORDER BY r.id LIMIT ? OFFSET ?"
    parameters = [value for _, value in active] + [limit, offset]
    with _session() as connection:
        rows = connection.execute(query, parameters).fetchall()
    return [dict(row) for row in rows]


def replace_record(record_id: int, data: Mapping[str, Any]) -> Row:
    """Повністю замінити змінювані поля запису; id не змінюється."""
    with _transaction() as connection:
        _select_record(connection, record_id)
        _require_category(connection, data["category_id"])
        cursor = connection.execute(UPDATE_RECORD, {**data, "id": record_id})
        if cursor.rowcount == 0:
            raise NotFoundError(f"Запис {record_id} не знайдено")
        return _select_record(connection, record_id)


def delete_record(record_id: int) -> None:
    """Видалити запис."""
    with _transaction() as connection:
        cursor = connection.execute(
            "DELETE FROM records WHERE id = ?", (record_id,)
        )
        if cursor.rowcount == 0:
            raise NotFoundError(f"Запис {record_id} не знайдено")


def seed_database(
    categories: Iterable[Mapping[str, Any]],
    records: Iterable[Mapping[str, Any]],
) -> bool:
    """Заповнити порожню базу; повернути False, якщо дані вже є."""
    with _transaction() as connection:
        filled = connection.execute(
            "SELECT EXISTS (SELECT 1 FROM categories)"
            " OR EXISTS (SELECT 1 FROM records)"
        ).fetchone()[0]
        if filled:
            return False
        connection.executemany(
            "INSERT INTO categories (id, name) VALUES (:id, :name)",
            categories,
        )
        connection.executemany(INSERT_RECORD, records)
        return True

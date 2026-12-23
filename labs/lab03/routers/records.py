"""Маршрути вимірювань."""

from typing import Annotated

from fastapi import APIRouter, Body, Path, Query, status

from labs.lab03 import repository
from labs.lab03.config import MAX_SQLITE_INTEGER, VALUE_MAX, VALUE_MIN
from labs.lab03.schemas import (
    ErrorRead,
    RecordCreate,
    RecordRead,
    RecordReplace,
    Status,
)

router = APIRouter(prefix="/records", tags=["Вимірювання"])

RecordId = Annotated[
    int, Path(gt=0, le=MAX_SQLITE_INTEGER, description="id запису")
]
NOT_FOUND = {404: {"model": ErrorRead, "description": "Запис не знайдено"}}
WRITE_ERRORS = {
    404: {
        "model": ErrorRead,
        "description": "Запис або категорію не знайдено",
    },
    409: {"model": ErrorRead, "description": "Такий code уже існує"},
}


@router.get("", summary="Список вимірювань", response_model=list[RecordRead])
def list_records(
    category_id: Annotated[
        int | None,
        Query(gt=0, le=MAX_SQLITE_INTEGER, description="Лише ця категорія"),
    ] = None,
    status: Annotated[Status | None, Query(description="Лише статус")] = None,
    min_value: Annotated[
        float | None,
        Query(
            ge=VALUE_MIN,
            le=VALUE_MAX,
            allow_inf_nan=False,
            description="value >= min_value, %",
        ),
    ] = None,
    q: Annotated[
        str | None,
        Query(
            min_length=1,
            max_length=120,
            description="Буквальний підрядок у title, з урахуванням регістру",
        ),
    ] = None,
    limit: Annotated[
        int, Query(ge=1, le=100, description="Кількість записів")
    ] = 20,
    offset: Annotated[
        int,
        Query(ge=0, le=MAX_SQLITE_INTEGER, description="Скільки пропустити"),
    ] = 0,
):
    """Повернути записи за зростанням id; фільтри об'єднано через AND."""
    return repository.list_records(
        category_id=category_id,
        status=status,
        min_value=min_value,
        q=q,
        limit=limit,
        offset=offset,
    )


@router.get(
    "/{record_id}",
    summary="Одне вимірювання",
    response_model=RecordRead,
    responses=NOT_FOUND,
)
def get_record(record_id: RecordId):
    """Повернути запис за id."""
    return repository.get_record(record_id)


@router.post(
    "",
    summary="Створити вимірювання",
    response_model=RecordRead,
    status_code=status.HTTP_201_CREATED,
    responses=WRITE_ERRORS,
)
def create_record(record: RecordCreate):
    """Створити запис; id призначає база."""
    return repository.create_record(record.model_dump())


@router.post(
    "/bulk",
    summary="Створити пакет вимірювань",
    response_model=list[RecordRead],
    status_code=status.HTTP_201_CREATED,
    responses=WRITE_ERRORS,
)
def create_records(
    records: Annotated[list[RecordCreate], Body(min_length=1, max_length=100)],
):
    """Зберегти всі записи пакета або жодного."""
    return repository.create_records(item.model_dump() for item in records)


@router.put(
    "/{record_id}",
    summary="Замінити вимірювання",
    response_model=RecordRead,
    responses=WRITE_ERRORS,
)
def replace_record(record_id: RecordId, record: RecordReplace):
    """Замінити всі змінювані поля запису."""
    return repository.replace_record(record_id, record.model_dump())


@router.delete(
    "/{record_id}",
    summary="Видалити вимірювання",
    status_code=status.HTTP_204_NO_CONTENT,
    responses=NOT_FOUND,
)
def delete_record(record_id: RecordId) -> None:
    """Видалити запис."""
    repository.delete_record(record_id)

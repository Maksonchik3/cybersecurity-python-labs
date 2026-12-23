"""Pydantic-моделі запитів, відповідей і початкових даних."""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from labs.lab03.config import (
    MAX_SQLITE_INTEGER,
    SEED_CATEGORIES,
    SEED_RECORDS,
    VALUE_MAX,
    VALUE_MIN,
)

Status = Literal["new", "in_progress", "done"]
# strict=True: рядок "5" або true не перетворюються на число неявно.
EntityId = Annotated[int, Field(gt=0, le=MAX_SQLITE_INTEGER, strict=True)]


class InputModel(BaseModel):
    """Спільні правила вхідних даних: обрізання пробілів, без зайвих полів."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")


class CategoryCreate(InputModel):
    """Дані нової категорії."""

    name: str = Field(min_length=2, max_length=40, examples=["network"])


class CategoryRead(BaseModel):
    """Категорія у відповіді."""

    id: int
    name: str


class RecordCreate(InputModel):
    """Дані нового вимірювання."""

    code: str = Field(min_length=3, max_length=40, examples=["V10-TEST"])
    title: str = Field(
        min_length=3, max_length=120, examples=["Вимірювання сервера 09"]
    )
    category_id: EntityId = Field(examples=[1])
    value: float = Field(
        ge=VALUE_MIN,
        le=VALUE_MAX,
        allow_inf_nan=False,
        strict=True,
        description="Використання ресурсу, %",
        examples=[82.5],
    )
    status: Status


class RecordReplace(RecordCreate):
    """Повна заміна змінюваних полів: усі поля обов'язкові."""


class RecordRead(BaseModel):
    """Вимірювання у відповіді разом із назвою категорії."""

    id: int
    code: str
    title: str
    category_id: int
    category_name: str
    value: float
    status: Status


class StudentRead(BaseModel):
    """Дані студента."""

    student_name: str
    group_name: str
    variant_number: int


class PingRead(BaseModel):
    """Відповідь перевірки доступності."""

    status: str


class ErrorRead(BaseModel):
    """Повідомлення про очікувану помилку."""

    detail: str


class SeedCategory(CategoryCreate):
    """Категорія початкового набору з явно заданим id."""

    id: EntityId


class SeedData(InputModel):
    """Структура файла seed.json."""

    categories: list[SeedCategory] = Field(
        min_length=SEED_CATEGORIES, max_length=SEED_CATEGORIES
    )
    records: list[RecordCreate] = Field(
        min_length=SEED_RECORDS, max_length=SEED_RECORDS
    )

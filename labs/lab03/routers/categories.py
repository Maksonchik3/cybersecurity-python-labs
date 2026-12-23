"""Маршрути категорій."""

from typing import Annotated

from fastapi import APIRouter, Path, status

from labs.lab03 import repository
from labs.lab03.config import MAX_SQLITE_INTEGER
from labs.lab03.schemas import CategoryCreate, CategoryRead, ErrorRead

router = APIRouter(prefix="/categories", tags=["Категорії"])

CategoryId = Annotated[
    int, Path(gt=0, le=MAX_SQLITE_INTEGER, description="id категорії")
]


@router.get("", summary="Список категорій", response_model=list[CategoryRead])
def list_categories():
    """Повернути всі категорії за зростанням id."""
    return repository.list_categories()


@router.post(
    "",
    summary="Створити категорію",
    response_model=CategoryRead,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"model": ErrorRead, "description": "Назва вже існує"}},
)
def create_category(category: CategoryCreate):
    """Створити категорію з унікальною назвою."""
    return repository.create_category(category.name)


@router.delete(
    "/{category_id}",
    summary="Видалити порожню категорію",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        404: {"model": ErrorRead, "description": "Категорію не знайдено"},
        409: {"model": ErrorRead, "description": "Категорія містить записи"},
    },
)
def delete_category(category_id: CategoryId) -> None:
    """Видалити категорію, у якій немає записів."""
    repository.delete_category(category_id)

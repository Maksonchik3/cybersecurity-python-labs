"""FastAPI-застосунок: життєвий цикл, маршрути та обробка помилок.

Запуск із кореня репозиторію:
    uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
"""

import logging
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from labs.lab03 import repository
from labs.lab03.config import DESCRIPTION, TITLE
from labs.lab03.database import initialize_database
from labs.lab03.routers import categories, records
from labs.lab03.schemas import PingRead, StudentRead
from shared.student import GROUP_NAME, STUDENT_NAME, VARIANT_NUMBER

LOGGER = logging.getLogger("uvicorn.error")

ERROR_STATUS = {
    repository.NotFoundError: 404,
    repository.ConflictError: 409,
    repository.InvalidDataError: 422,
}


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    """Створити відсутні таблиці під час запуску; дані не змінювати."""
    initialize_database()
    yield


app = FastAPI(
    title=TITLE, description=DESCRIPTION, version="1.0.0", lifespan=lifespan
)
app.include_router(categories.router)
app.include_router(records.router)


@app.exception_handler(repository.RepositoryError)
def handle_repository_error(
    _: Request, error: repository.RepositoryError
) -> JSONResponse:
    """Перетворити очікувану помилку шару даних на 404, 409 або 422."""
    return JSONResponse(
        {"detail": str(error)}, status_code=ERROR_STATUS[type(error)]
    )


@app.exception_handler(RequestValidationError)
def handle_validation_error(
    _: Request, error: RequestValidationError
) -> JSONResponse:
    """Пояснити помилку моделі без повторення введених значень.

    Введене значення може бути NaN, а його не можна записати в JSON.
    """
    detail = [
        {"type": item["type"], "loc": item["loc"], "msg": item["msg"]}
        for item in error.errors()
    ]
    return JSONResponse({"detail": detail}, status_code=422)


@app.exception_handler(sqlite3.Error)
def handle_database_error(_: Request, error: sqlite3.Error) -> JSONResponse:
    """Записати деталі в журнал, а клієнту повернути загальний текст."""
    LOGGER.error("Помилка SQLite", exc_info=error)
    return JSONResponse(
        {"detail": "Внутрішня помилка сервера"}, status_code=500
    )


@app.get(
    "/ping",
    summary="Перевірка доступності",
    response_model=PingRead,
    tags=["Службові"],
)
def ping():
    """Підтвердити, що API працює."""
    return {"status": "ok"}


@app.get(
    "/student",
    summary="Дані студента",
    response_model=StudentRead,
    tags=["Службові"],
)
def student():
    """Повернути ПІБ, групу та номер варіанта."""
    return {
        "student_name": STUDENT_NAME,
        "group_name": GROUP_NAME,
        "variant_number": VARIANT_NUMBER,
    }

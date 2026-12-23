"""Клієнт NVD CVE API 2.0: заголовки та один GET-запит."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
API_KEY_VARIABLE = "NVD_API_KEY"
# (встановлення з'єднання, очікування між порціями даних), секунди.
TIMEOUT = (3.05, 10)


class UnexpectedStatusError(Exception):
    """Сервіс відповів без HTTP-помилки, але не статусом 200."""

    def __init__(self, status_code: int) -> None:
        """Зберегти код статусу для повідомлення користувачу."""
        super().__init__(f"неочікуваний статус {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Скласти заголовки; ключ читається із середовища під час виклику."""
    headers = {"Accept": "application/json"}
    api_key = os.getenv(API_KEY_VARIABLE, "").strip()
    if api_key:
        headers["apiKey"] = api_key
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконати один GET-запит і повернути декодоване JSON-тіло.

    Структуру даних функція не перевіряє: це завдання модуля analysis.
    Мережеві та HTTP-помилки надходять як винятки Requests, інші статуси,
    крім 200 (зокрема перенаправлення), — як UnexpectedStatusError.
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()

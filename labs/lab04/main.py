"""Консольна утиліта: запис CVE з NVD → JSON-звіт за правилом варіанта.

Приклад:
    python -m labs.lab04.main --cve CVE-2099-10001 \
        --input labs/lab04/data/nvd_sample.json
"""

import argparse
import json
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2

CVE_RE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


class SourceError(Exception):
    """Дані не вдалося отримати; текст призначено користувачу."""


def cve_identifier(text: str) -> str:
    """Перевірити формат ідентифікатора для argparse."""
    if not CVE_RE.fullmatch(text):
        raise argparse.ArgumentTypeError(
            "очікується формат CVE-РРРР-NNNN, наприклад CVE-2021-44228"
        )
    return text


def build_parser() -> argparse.ArgumentParser:
    """Описати аргументи командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE з NVD за правилом варіанта.",
    )
    parser.add_argument(
        "--cve", required=True, type=cve_identifier, help="ідентифікатор CVE"
    )
    parser.add_argument(
        "--input",
        type=Path,
        help="локальна відповідь NVD у JSON; мережа не використовується",
    )
    return parser


def load_response(path: Path) -> Any:
    """Прочитати збережену відповідь NVD з UTF-8 JSON-файла."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def read_local(path: Path) -> Any:
    """Прочитати файл, перетворивши збій на зрозуміле пояснення."""
    try:
        return load_response(path)
    except OSError as error:
        reason = error.strerror or type(error).__name__
        raise SourceError(
            f"не вдалося прочитати файл {path}: {reason}"
        ) from error
    except UnicodeDecodeError as error:
        raise SourceError(f"файл {path} не в кодуванні UTF-8") from error
    except json.JSONDecodeError as error:
        raise SourceError(
            f"файл {path} містить некоректний JSON "
            f"(рядок {error.lineno}, позиція {error.colno})"
        ) from error


def read_remote(cve_id: str) -> Any:
    """Отримати відповідь NVD; деталі винятків у тексті не розкривати."""
    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.JSONDecodeError as error:
        raise SourceError("NVD повернула некоректний JSON") from error
    except requests.Timeout as error:
        raise SourceError("вичерпано час очікування NVD") from error
    except requests.ConnectionError as error:
        raise SourceError("не вдалося з'єднатися з NVD") from error
    except requests.HTTPError as error:
        response = error.response
        code = "невідомий" if response is None else response.status_code
        raise SourceError(f"HTTP-помилка NVD, статус {code}") from error
    except api_client.UnexpectedStatusError as error:
        raise SourceError(
            f"неочікуваний статус NVD: {error.status_code}"
        ) from error
    except requests.RequestException as error:
        raise SourceError("запит до NVD не виконано") from error


def is_valid_variant(value: object) -> bool:
    """Перевірити, що номер варіанта — ціле від 1 до 15, а не bool."""
    return type(value) is int and 1 <= value <= 15


def main(argv: Sequence[str] | None = None) -> int:
    """Сформувати звіт і повернути код завершення."""
    if not is_valid_variant(VARIANT_NUMBER):
        print(
            "Помилка: VARIANT_NUMBER має бути цілим числом від 1 до 15",
            file=sys.stderr,
        )
        return EXIT_USAGE_ERROR
    args = build_parser().parse_args(argv)
    try:
        if args.input is not None:
            payload = read_local(args.input)
        else:
            payload = read_remote(args.cve)
    except SourceError as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return EXIT_DATA_ERROR
    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as error:
        print(f"Помилка структури даних: {error}", file=sys.stderr)
        return EXIT_DATA_ERROR
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    # У Windows перенаправлене виведення інакше отримає системне кодування.
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())

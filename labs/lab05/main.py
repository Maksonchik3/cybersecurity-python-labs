"""Командний інтерфейс: дві HTML-сторінки → чотири файли результатів.

Приклад:
    python -m labs.lab05.main --input-dir labs/lab05/data/variant_10 \
        --output-dir labs/lab05/results/run_01
"""

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

import pandas as pd

from labs.lab05 import analysis
from labs.lab05.parsing import PageStructureError, parse_page
from shared.student import VARIANT_NUMBER

# Варіант 10: енергоспоживання, добове спостереження будівлі.
# x — кількість активних приладів, y — споживання, кВт·год.
SUPPORTED_VARIANT = 10
THRESHOLD = 20

PAGE_NAMES = ("page_1.html", "page_2.html")


class PipelineError(Exception):
    """Причина зупинки; текст призначено користувачу."""


def read_raw_table(input_dir: Path) -> pd.DataFrame:
    """Прочитати сторінки у визначеному порядку та об'єднати записи."""
    records = []
    for name in PAGE_NAMES:
        path = input_dir / name
        try:
            html = path.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            raise PipelineError(f"Файл не в UTF-8: {path}") from error
        except OSError as error:
            raise PipelineError(
                f"Не вдалося прочитати {path}: {error.strerror}"
            ) from error
        try:
            records.extend(parse_page(html, name))
        except PageStructureError as error:
            raise PipelineError(
                f"Неправильна структура сторінки {path}: {error}"
            ) from error
    return pd.DataFrame(records, columns=analysis.RAW_COLUMNS)


def check_output_dir(output_dir: Path) -> None:
    """Переконатися, що каталог результатів новий або порожній."""
    try:
        if output_dir.exists() and any(output_dir.iterdir()):
            raise PipelineError(
                f"Каталог результатів непорожній: {output_dir}. "
                "Виберіть новий або порожній каталог."
            )
    except OSError as error:
        raise PipelineError(
            f"Каталог результатів недоступний: {output_dir}: {error.strerror}"
        ) from error


def analyze(raw: pd.DataFrame) -> tuple[dict[str, str], pd.DataFrame, dict]:
    """Проаналізувати дані та підготувати вміст усіх файлів у пам'яті."""
    cleaning = analysis.clean_records(raw)
    if cleaning.clean.empty:
        raise PipelineError("Після очищення не лишилося придатних рядків")
    try:
        summary = analysis.build_summary(cleaning, VARIANT_NUMBER, THRESHOLD)
    except analysis.AnalysisError as error:
        raise PipelineError(f"Помилка обчислення: {error}") from error
    groups = analysis.summarize_groups(cleaning.clean, THRESHOLD)
    files = {
        "clean.csv": cleaning.clean.to_csv(
            index=False, date_format="%Y-%m-%d", lineterminator="\n"
        ),
        "rejected.csv": cleaning.rejected.to_csv(
            index=False, lineterminator="\n"
        ),
        "group_summary.csv": groups.to_csv(index=False, lineterminator="\n"),
        "summary.json": json.dumps(
            summary, ensure_ascii=False, indent=2, allow_nan=False
        )
        + "\n",
    }
    return files, groups, summary


def write_files(output_dir: Path, files: dict[str, str]) -> None:
    """Записати готові файли; у разі збою повідомити про неповноту."""
    path = output_dir
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            path = output_dir / name
            path.write_text(content, encoding="utf-8", newline="\n")
    except OSError as error:
        raise PipelineError(
            f"Не вдалося записати {path}: {error.strerror}. "
            "Результат неповний."
        ) from error


def print_conclusion(groups: pd.DataFrame, summary: dict) -> None:
    """Коротко показати якість даних, відбір і загальну кореляцію."""
    quality = summary["quality"]
    print(
        f"Карток: {quality['raw_count']}, "
        f"відхилено: {quality['rejected_count']}, "
        f"повторів: {quality['duplicate_count']}, "
        f"чистих рядків: {quality['clean_count']}"
    )
    best = int(groups["above_count"].max())
    if best > 0:
        names = groups.loc[groups["above_count"] == best, "group"]
        print(
            f"Найбільше записів із y >= {THRESHOLD}: "
            f"{', '.join(names)} ({best})"
        )
    else:
        print(f"Записів із y >= {THRESHOLD} немає")
    overall = summary["correlation"]["overall"]
    if overall["r"] is None:
        print(f"Загальна кореляція: {overall['status']}")
    else:
        print(
            f"Загальний коефіцієнт Пірсона: {overall['r']:.4f} "
            f"(пар: {overall['pairs']})"
        )


def build_parser() -> argparse.ArgumentParser:
    """Описати аргументи командного рядка."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab05.main",
        description="Аналіз енергоспоживання будівель (варіант 10).",
    )
    parser.add_argument(
        "--input-dir",
        type=Path,
        required=True,
        help="каталог із page_1.html і page_2.html",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        required=True,
        help="новий або порожній каталог результатів",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Виконати весь процес і повернути код завершення."""
    args = build_parser().parse_args(argv)
    try:
        if VARIANT_NUMBER != SUPPORTED_VARIANT:
            raise PipelineError(
                f"Програма реалізує варіант {SUPPORTED_VARIANT}, "
                f"а VARIANT_NUMBER = {VARIANT_NUMBER}"
            )
        check_output_dir(args.output_dir)
        raw = read_raw_table(args.input_dir)
        files, groups, summary = analyze(raw)
        write_files(args.output_dir, files)
    except PipelineError as error:
        print(f"Помилка: {error}", file=sys.stderr)
        return 1
    print_conclusion(groups, summary)
    print(f"Готово. Файли записано до {args.output_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

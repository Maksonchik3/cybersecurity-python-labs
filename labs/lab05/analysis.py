"""Очищення таблиці, групове зведення та числові характеристики."""

from typing import Any, NamedTuple

import numpy as np
import pandas as pd
from scipy import stats

RAW_COLUMNS = [
    "source_file",
    "card_index",
    "record_id",
    "observed_at",
    "group",
    "x",
    "y",
]
GROUPS = ("group-1", "group-2", "group-3", "group-4")
MISSING_Y = ("", "—")
MIN_PAIRS = 3

DATE_PATTERN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}"
NUMBER_PATTERN = r"[+-]?[0-9]+(?:[.,][0-9]+)?(?:[eE][+-]?[0-9]+)?"


class AnalysisError(ValueError):
    """Дані не дозволяють отримати правильний результат."""


class CleaningResult(NamedTuple):
    """Чиста таблиця, відхилені рядки та показники якості."""

    clean: pd.DataFrame
    rejected: pd.DataFrame
    quality: dict[str, int]


def _to_number(text: pd.Series) -> pd.Series:
    """Перетворити текст на числа; усе непридатне стає пропуском."""
    valid = text.str.fullmatch(NUMBER_PATTERN)
    numbers = pd.to_numeric(
        text.where(valid).str.replace(",", ".", regex=False),
        errors="coerce",
    ).astype("float64")
    return numbers.where(np.isfinite(numbers) & (numbers >= 0))


def _to_date(text: pd.Series) -> pd.Series:
    """Перетворити YYYY-MM-DD на дату; неможлива дата стає пропуском."""
    valid = text.str.fullmatch(DATE_PATTERN)
    return pd.to_datetime(
        text.where(valid), format="%Y-%m-%d", errors="coerce"
    )


def clean_records(raw: pd.DataFrame) -> CleaningResult:
    """Застосувати правила очищення та порахувати показники якості."""
    raw = raw[RAW_COLUMNS].reset_index(drop=True)
    text = raw[["record_id", "observed_at", "group", "x", "y"]].apply(
        lambda column: column.astype("str").str.strip()
    )
    dates = _to_date(text["observed_at"])
    x = _to_number(text["x"])
    y = _to_number(text["y"])
    # Дозволений пропуск визначається за текстом до перетворення: після
    # нього "—" і "помилка" вже не розрізнити.
    y_allowed_missing = text["y"].isin(MISSING_Y)

    checks = [
        (text["record_id"] == "", "відсутній record_id"),
        (dates.isna(), "observed_at: не календарна дата YYYY-MM-DD"),
        (~text["group"].isin(GROUPS), "group: невідома група"),
        (x.isna(), "x: не скінченне невід'ємне число"),
        (
            y.isna() & ~y_allowed_missing,
            "y: не скінченне невід'ємне число",
        ),
    ]
    reason = pd.Series("", index=raw.index, dtype="str")
    for failed, message in checks:
        reason = reason.mask(failed & (reason == ""), message)
    is_rejected = reason != ""
    rejected = raw.assign(reason=reason)[is_rejected]

    valid = raw.assign(
        record_id=text["record_id"],
        observed_at=dates,
        group=text["group"],
        x=x,
        y=y,
    )[~is_rejected]
    clean = valid.drop_duplicates(subset="record_id", keep="first")

    quality = {
        "raw_count": len(raw),
        "rejected_count": len(rejected),
        "duplicate_count": int(valid.duplicated("record_id").sum()),
        "clean_count": len(clean),
        "missing_y_count": int(clean["y"].isna().sum()),
    }
    accounted = (
        quality["rejected_count"]
        + quality["duplicate_count"]
        + quality["clean_count"]
    )
    if accounted != quality["raw_count"]:
        raise AnalysisError("Кількості рядків після очищення не збігаються")
    return CleaningResult(
        clean.reset_index(drop=True), rejected.reset_index(drop=True), quality
    )


def summarize_groups(clean: pd.DataFrame, threshold: float) -> pd.DataFrame:
    """Побудувати зведення за групами; невідомі y не досягають порога."""
    return (
        clean.assign(above=clean["y"] >= threshold)
        .groupby("group", sort=True)
        .agg(
            rows=("y", "size"),
            known_y=("y", "count"),
            missing_y=("y", lambda values: int(values.isna().sum())),
            mean_y=("y", "mean"),
            median_y=("y", "median"),
            above_count=("above", "sum"),
        )
        .reset_index()
    )


def summarize_numpy(clean: pd.DataFrame) -> dict[str, float | None]:
    """Обчислити середнє та стандартне відхилення (ddof=0) відомих y."""
    values = clean["y"].dropna().to_numpy(dtype=float)
    if values.size == 0:
        return {"mean_y": None, "std_y": None}
    with np.errstate(over="ignore", invalid="ignore"):
        mean, std = np.mean(values), np.std(values, ddof=0)
    if not (np.isfinite(mean) and np.isfinite(std)):
        raise AnalysisError(
            "Середнє або стандартне відхилення y не є скінченним числом"
        )
    return {"mean_y": float(mean), "std_y": float(std)}


def correlate(table: pd.DataFrame) -> dict[str, Any]:
    """Обчислити коефіцієнт Пірсона за повними парами (x, y)."""
    # Одна маска для обох стовпців зберігає відповідність у парах.
    pairs = table.loc[table["x"].notna() & table["y"].notna(), ["x", "y"]]
    result = {"pairs": len(pairs), "r": None, "status": "ok"}
    if len(pairs) < MIN_PAIRS:
        result["status"] = "insufficient_data"
    elif (pairs.nunique() == 1).any():
        result["status"] = "constant_input"
    else:
        with np.errstate(all="ignore"):
            r = float(stats.pearsonr(pairs["x"], pairs["y"]).statistic)
        if not np.isfinite(r):
            raise AnalysisError("Коефіцієнт кореляції не є скінченним числом")
        result["r"] = r
    return result


def build_summary(
    cleaning: CleaningResult, variant: int, threshold: float
) -> dict[str, Any]:
    """Скласти вміст summary.json зі звичайних типів Python."""
    clean = cleaning.clean
    return {
        "variant": variant,
        "threshold": threshold,
        "quality": cleaning.quality,
        "numpy_summary": summarize_numpy(clean),
        "correlation": {
            "overall": correlate(clean),
            "by_group": {
                str(name): correlate(rows)
                for name, rows in clean.groupby("group", sort=True)
            },
        },
    }

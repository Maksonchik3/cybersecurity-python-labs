"""Тести парсингу, очищення, обчислень і повного запуску."""

import json
from pathlib import Path

import pandas as pd
import pytest

from labs.lab05 import analysis, main
from labs.lab05.parsing import PageStructureError, parse_page

DATA_DIR = Path(__file__).resolve().parents[1] / "data" / "variant_10"
RESULT_FILES = {
    "clean.csv",
    "rejected.csv",
    "group_summary.csv",
    "summary.json",
}


def make_card(record_id="A-1", x="1", y="2,5", date="2026-10-19"):
    """Скласти HTML однієї картки."""
    return (
        f'<article class="measurement featured" data-id="{record_id}">'
        f'<h2>Запис <span>7</span></h2><time datetime="{date}">Дата</time>'
        f'<span class="group"> group-1 </span><span class="x"> {x} </span>'
        f'<span class="y"> {y} </span></article>'
    )


def make_page(*cards):
    """Скласти сторінку зі службовим числом поза контейнером."""
    return (
        '<aside><span class="y">999999</span></aside>'
        + make_card("OUTSIDE")
        + f'<main id="measurements">{"".join(cards)}</main>'
    )


def make_raw(rows):
    """Скласти первинну таблицю зі словників із полями, що змінюються."""
    default = {
        "source_file": "page_1.html",
        "observed_at": "2026-10-19",
        "group": "group-1",
        "x": "1",
        "y": "2",
    }
    return pd.DataFrame(
        [
            {**default, "card_index": i, "record_id": f"A-{i}", **row}
            for i, row in enumerate(rows, start=1)
        ]
    )


def test_parse_only_cards_inside_container():
    """Картка в контейнері потрапляє до записів, елементи поза ним — ні."""
    assert parse_page(make_page(make_card()), "page_1.html") == [
        {
            "source_file": "page_1.html",
            "card_index": 1,
            "record_id": "A-1",
            "observed_at": "2026-10-19",
            "group": "group-1",
            "x": "1",
            "y": "2,5",
        }
    ]


def test_parse_missing_fields_as_empty_strings():
    """Відсутні поля стають порожніми рядками, а картка лишається."""
    html = make_page('<article class="measurement"></article>', make_card())
    first, second = parse_page(html, "page_2.html")
    assert first["card_index"] == 1
    fields = ("record_id", "observed_at", "group", "x", "y")
    assert [first[name] for name in fields] == [""] * 5
    assert second["card_index"] == 2
    assert second["y"] == "2,5"


@pytest.mark.parametrize("html", ["", make_card(), make_page()])
def test_parse_reports_wrong_structure(html):
    """Без контейнера або карток розбір завершується помилкою."""
    with pytest.raises(PageStructureError, match=r"page_1\.html"):
        parse_page(html, "page_1.html")


def test_clean_converts_and_keeps_missing_y():
    """Кома стає крапкою, пропуск y лишається, текст відхиляється."""
    raw = make_raw(
        [
            {"x": " 1,5 ", "y": "2.5"},
            {"y": "—"},
            {"y": "  "},
            {"y": "0"},
            {"y": "помилка"},
        ]
    )
    clean, rejected, quality = analysis.clean_records(raw)
    assert clean["x"].tolist() == [1.5, 1.0, 1.0, 1.0]
    assert clean["y"].isna().tolist() == [False, True, True, False]
    assert clean["y"].dropna().tolist() == [2.5, 0.0]
    assert pd.api.types.is_datetime64_any_dtype(clean["observed_at"])
    assert rejected["card_index"].tolist() == [5]
    assert rejected["y"].tolist() == ["помилка"]
    assert rejected["reason"].str.startswith("y:").all()
    assert quality == {
        "raw_count": 5,
        "rejected_count": 1,
        "duplicate_count": 0,
        "clean_count": 4,
        "missing_y_count": 2,
    }


@pytest.mark.parametrize(
    "field, value",
    [
        ("record_id", "  "),
        ("observed_at", ""),
        ("observed_at", "2026-02-30"),
        ("observed_at", "2026-2-03"),
        ("observed_at", "2026-10-19T00:00"),
        ("group", "group-5"),
        ("x", ""),
        ("x", "—"),
        ("x", "-1"),
        ("x", "nan"),
        ("x", "1e999"),
        ("x", "1_000"),
        ("y", "inf"),
        ("y", "-0,5"),
        ("y", "1,000.5"),
    ],
)
def test_clean_rejects_invalid_row(field, value):
    """Непридатне поле відхиляє рядок і вказується в причині."""
    result = analysis.clean_records(make_raw([{field: value}, {}]))
    assert result.quality["rejected_count"] == 1
    assert field in result.rejected["reason"].item()
    assert result.clean["record_id"].tolist() == ["A-2"]


def test_duplicate_keeps_first_valid_row():
    """Відхилений рядок не витісняє придатний із тим самим ID."""
    raw = make_raw(
        [
            {"record_id": "D", "y": "abc"},
            {"record_id": "D", "y": "10"},
            {"record_id": " D ", "y": "30", "source_file": "page_2.html"},
        ]
    )
    clean, _, quality = analysis.clean_records(raw)
    assert clean["y"].tolist() == [10.0]
    assert clean["card_index"].tolist() == [2]
    assert quality["rejected_count"] == 1
    assert quality["duplicate_count"] == 1
    assert quality["clean_count"] == 1


def test_control_example():
    """Приклад із розділу 6.2: y = [10, None, 30], T = 30."""
    raw = make_raw(
        [{"x": "1", "y": "10"}, {"x": "2", "y": "—"}, {"x": "3", "y": "30"}]
    )
    cleaning = analysis.clean_records(raw)
    groups = analysis.summarize_groups(cleaning.clean, 30)
    assert groups.to_dict("records") == [
        {
            "group": "group-1",
            "rows": 3,
            "known_y": 2,
            "missing_y": 1,
            "mean_y": 20.0,
            "median_y": 20.0,
            "above_count": 1,
        }
    ]
    expected = {"pairs": 2, "r": None, "status": "insufficient_data"}
    assert analysis.build_summary(cleaning, 10, 30) == {
        "variant": 10,
        "threshold": 30,
        "quality": {
            "raw_count": 3,
            "rejected_count": 0,
            "duplicate_count": 0,
            "clean_count": 3,
            "missing_y_count": 1,
        },
        "numpy_summary": {"mean_y": 20.0, "std_y": 10.0},
        "correlation": {
            "overall": expected,
            "by_group": {"group-1": expected},
        },
    }


@pytest.mark.parametrize(
    "x, y, r, status",
    [
        ([1, 2, 3], [3, 2, 1], -1.0, "ok"),
        ([1, 2, 3], [1, 3, 2], 0.5, "ok"),
        ([5, 5, 5], [1, 2, 3], None, "constant_input"),
        ([1, 2, 3], [4, 4, 4], None, "constant_input"),
        ([5, 5], [1, 2], None, "insufficient_data"),
    ],
)
def test_correlation(x, y, r, status):
    """Коефіцієнт або статус відповідає парам спостережень."""
    table = pd.DataFrame({"x": x, "y": y}, dtype=float)
    result = analysis.correlate(table)
    assert result["pairs"] == len(x)
    assert result["status"] == status
    assert result["r"] == (None if r is None else pytest.approx(r))


def test_correlation_keeps_pairs_together():
    """Пропуск y вилучає всю пару, а не лише одне число."""
    table = pd.DataFrame({"x": [1, 9, 2, 3], "y": [3, None, 2, 1]})
    result = analysis.correlate(table)
    assert result["pairs"] == 3
    assert result["r"] == pytest.approx(-1)


def test_run_on_variant_data(tmp_path, capsys):
    """Повний запуск дає контрольні кількості з методички."""
    output = tmp_path / "new" / "run"
    code = main.main(
        ["--input-dir", str(DATA_DIR), "--output-dir", str(output)]
    )
    assert code == 0
    assert "Готово" in capsys.readouterr().out
    assert {path.name for path in output.iterdir()} == RESULT_FILES
    summary = json.loads((output / "summary.json").read_text("utf-8"))
    assert summary["variant"] == 10
    assert summary["threshold"] == 20
    assert summary["quality"] == {
        "raw_count": 40,
        "rejected_count": 4,
        "duplicate_count": 2,
        "clean_count": 34,
        "missing_y_count": 2,
    }
    assert summary["correlation"]["overall"]["pairs"] == 32
    group_4 = summary["correlation"]["by_group"]["group-4"]
    assert group_4 == {"pairs": 8, "r": None, "status": "constant_input"}
    groups = pd.read_csv(output / "group_summary.csv")
    assert groups["rows"].tolist() == [9, 9, 8, 8]
    assert groups["known_y"].tolist() == [8, 8, 8, 8]


def write_pages(directory, *cards):
    """Записати дві однакові тестові сторінки."""
    for name in main.PAGE_NAMES:
        (directory / name).write_text(make_page(*cards), encoding="utf-8")


def run(tmp_path, capsys):
    """Запустити програму на сторінках із tmp_path."""
    output = tmp_path / "out"
    code = main.main(
        ["--input-dir", str(tmp_path), "--output-dir", str(output)]
    )
    return code, output, capsys.readouterr().err


def test_all_y_missing(tmp_path, capsys):
    """Якщо всі y пропущені, статистики дорівнюють null."""
    write_pages(tmp_path, make_card(y="—"))
    code, output, _ = run(tmp_path, capsys)
    assert code == 0
    summary = json.loads((output / "summary.json").read_text("utf-8"))
    assert summary["numpy_summary"] == {"mean_y": None, "std_y": None}
    overall = summary["correlation"]["overall"]
    assert overall["status"] == "insufficient_data"
    lines = (output / "group_summary.csv").read_text("utf-8").splitlines()
    assert lines[1] == "group-1,1,0,1,,,0"
    rejected = (output / "rejected.csv").read_text("utf-8")
    assert rejected.strip().endswith("x,y,reason")


def test_overflow_writes_nothing(tmp_path, capsys):
    """Нескінченне середнє зупиняє програму до запису файлів."""
    write_pages(tmp_path, make_card("A", y="1e308"), make_card("B", y="1e308"))
    code, output, err = run(tmp_path, capsys)
    assert code == 1
    assert "Помилка обчислення" in err
    assert not output.exists()


def test_non_empty_output_is_not_overwritten(tmp_path, capsys):
    """Непорожній каталог результатів лишається без змін."""
    write_pages(tmp_path, make_card())
    (tmp_path / "out").mkdir()
    (tmp_path / "out" / "old.txt").write_text("old", encoding="utf-8")
    code, output, err = run(tmp_path, capsys)
    assert code == 1
    assert "непорожній" in err
    assert [path.name for path in output.iterdir()] == ["old.txt"]


@pytest.mark.parametrize(
    "content, message",
    [
        (None, "Не вдалося прочитати"),
        (b"\xff\xfe\xff", "UTF-8"),
        (b"<p>empty</p>", "структура"),
        (make_page(make_card(x="abc")).encode(), "придатних рядків"),
    ],
)
def test_bad_input(tmp_path, capsys, content, message):
    """Непридатні вхідні дані дають код 1 і не створюють результатів."""
    if content is not None:
        for name in main.PAGE_NAMES:
            (tmp_path / name).write_bytes(content)
    code, output, err = run(tmp_path, capsys)
    assert code == 1
    assert message in err
    assert not output.exists()

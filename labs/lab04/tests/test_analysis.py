"""Тести перевірки даних і правила варіанта 10.

Правило: baseScore >= 6.0 і privilegesRequired == "LOW".
"""

import copy

import pytest

from labs.lab04.analysis import build_report, extract_record

CVE_ID = "CVE-2099-10001"
VARIANT = 10


def analyze(payload):
    """Виконати обидва кроки аналізу для варіанта 10."""
    return build_report(extract_record(payload, CVE_ID), CVE_ID, VARIANT)


@pytest.mark.parametrize(
    "score, privileges, expected",
    [
        (5.9, "LOW", "other"),
        (6.0, "LOW", "review"),
        (6, "LOW", "review"),
        (6.1, "LOW", "review"),
        (10.0, "LOW", "review"),
        (0, "LOW", "other"),
        (9.8, "NONE", "other"),
        (9.8, "HIGH", "other"),
    ],
)
def test_rule(payload, cvss, score, privileges, expected):
    """Рішення залежить від порога включно та від потрібних привілеїв."""
    cvss["baseScore"] = score
    cvss["privilegesRequired"] = privileges
    assert analyze(payload)["decision"] == expected


def test_full_report_for_sample(payload):
    """Синтетичний запис дає повний звіт зі станом other."""
    assert analyze(payload) == {
        "cve_id": "CVE-2099-10001",
        "variant": 10,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {
            "threshold": 6.0,
            "field": "privilegesRequired",
            "expected": "LOW",
        },
        "observed": "NONE",
        "decision": "other",
    }


@pytest.mark.parametrize(
    "variant, expected",
    [(number, "review") for number in range(1, 8)]
    + [(number, "other") for number in range(8, 16)],
)
def test_sample_for_every_variant(payload, variant, expected):
    """Таблиця правил дає для зразка стани, наведені в методичці."""
    report = build_report(extract_record(payload, CVE_ID), CVE_ID, variant)
    assert report["decision"] == expected


def test_not_found():
    """Порожній результат пошуку заповнює лише cve_id, variant і rule."""
    report = analyze({"vulnerabilities": []})
    assert report["decision"] == "not_found"
    filled = {key for key, value in report.items() if value is not None}
    assert filled == {"cve_id", "variant", "rule", "decision"}


def test_rejected_ignores_scores(payload, cve):
    """Для Rejected оцінки не аналізуються, навіть якщо вони хибні."""
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = None
    report = analyze(payload)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"].startswith("Synthetic")
    assert report["score"] is None
    assert report["observed"] is None


def test_missing_status_is_insufficient(payload, cve):
    """Без статусу оцінка не аналізується."""
    del cve["vulnStatus"]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None
    assert report["description"] is not None


@pytest.mark.parametrize(
    "metrics", [{}, {"cvssMetricV31": []}, {"cvssMetricV40": [{}]}]
)
def test_missing_v31_score_is_insufficient(payload, cve, metrics):
    """Без оцінки v3.1 даних бракує, хоч би які інші версії були."""
    cve["metrics"] = metrics
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


def test_missing_metrics_is_insufficient(payload, cve):
    """Відсутній розділ metrics означає брак оцінки."""
    del cve["metrics"]
    assert analyze(payload)["decision"] == "insufficient_data"


def test_missing_variant_field_keeps_score(payload, cvss):
    """Без поля варіанта рішення немає, але оцінка лишається у звіті."""
    del cvss["privilegesRequired"]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


def test_missing_base_score_is_insufficient(payload, cvss):
    """Відсутня baseScore не замінюється нулем."""
    del cvss["baseScore"]
    report = analyze(payload)
    assert report["decision"] == "insufficient_data"
    assert report["score"] is None


@pytest.mark.parametrize("value", [None, "", "low", "NETWORK", 1, ["LOW"]])
def test_invalid_variant_field(payload, cvss, value):
    """Недопустиме значення поля варіанта — помилка, а не брак даних."""
    cvss["privilegesRequired"] = value
    with pytest.raises(ValueError, match="privilegesRequired"):
        analyze(payload)


@pytest.mark.parametrize(
    "value",
    [None, "9.8", True, -0.1, 10.1, float("nan"), float("inf"), 10**400],
)
def test_invalid_base_score(payload, cvss, value):
    """Оцінка має бути скінченним числом від 0 до 10, не bool."""
    cvss["baseScore"] = value
    with pytest.raises(ValueError, match="baseScore"):
        analyze(payload)


def test_primary_has_priority(payload, cve):
    """Перша Primary вибирається навіть після Secondary."""
    metrics = cve["metrics"]["cvssMetricV31"]
    secondary = copy.deepcopy(metrics[0])
    secondary.update(type="Secondary", source="cna@example.invalid")
    secondary["cvssData"].update(baseScore=6.5, privilegesRequired="LOW")
    metrics.insert(0, secondary)
    report = analyze(payload)
    assert report["score_source"] == "nvd@nist.gov"
    assert report["score"] == 9.8
    assert report["decision"] == "other"


def test_first_metric_without_primary(payload, cve):
    """Без Primary вибирається перша оцінка разом зі своєю ознакою."""
    metrics = cve["metrics"]["cvssMetricV31"]
    metrics[0].update(type="Secondary", source="first@example.invalid")
    metrics[0]["cvssData"].update(baseScore=6.5, privilegesRequired="LOW")
    second = copy.deepcopy(metrics[0])
    second["source"] = "second@example.invalid"
    second["cvssData"]["baseScore"] = 2.0
    metrics.append(second)
    report = analyze(payload)
    assert report["score_source"] == "first@example.invalid"
    assert report["score"] == 6.5
    assert report["decision"] == "review"


@pytest.mark.parametrize(
    "response",
    [
        None,
        [],
        {},
        {"vulnerabilities": None},
        {"vulnerabilities": [{}]},
        {"vulnerabilities": [None]},
        {"vulnerabilities": [{"cve": {"id": "CVE-2099-10002"}}]},
        {"vulnerabilities": [{}, {}]},
    ],
)
def test_invalid_envelope(response):
    """Неправильна обгортка або чужий запис — помилка структури."""
    with pytest.raises(ValueError):
        extract_record(response, CVE_ID)


@pytest.mark.parametrize(
    "field, value",
    [
        ("vulnStatus", None),
        ("vulnStatus", ""),
        ("descriptions", None),
        ("descriptions", [{"lang": "en"}]),
        ("metrics", None),
        ("metrics", {"cvssMetricV31": None}),
        ("metrics", {"cvssMetricV31": ["text"]}),
        ("metrics", {"cvssMetricV31": [{"type": "Primary"}]}),
    ],
)
def test_invalid_record_fields(payload, cve, field, value):
    """Наявне поле неправильного типу не вважається відсутнім."""
    cve[field] = value
    with pytest.raises(ValueError):
        extract_record(payload, CVE_ID)


@pytest.mark.parametrize("value", [None, "", "3.0"])
def test_invalid_cvss_version(payload, cvss, value):
    """Версія, якщо вона є, має дорівнювати 3.1."""
    cvss["version"] = value
    with pytest.raises(ValueError, match="version"):
        extract_record(payload, CVE_ID)


def test_optional_report_fields_may_be_absent(payload, cve, cvss):
    """Відсутні версія, вектор, джерело й опис подаються як None."""
    del cvss["version"], cvss["vectorString"], cve["descriptions"]
    del cve["metrics"]["cvssMetricV31"][0]["source"]
    report = analyze(payload)
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["score_source"] is None
    assert report["description"] is None
    assert report["decision"] == "other"


def test_first_non_empty_english_description(payload, cve):
    """Порожні описи та описи іншими мовами пропускаються."""
    cve["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "  "},
        {"lang": "en", "value": "First"},
        {"lang": "en", "value": "Second"},
    ]
    assert analyze(payload)["description"] == "First"


def test_payload_is_not_modified(payload):
    """Аналіз не змінює отриману відповідь."""
    before = copy.deepcopy(payload)
    analyze(payload)
    assert payload == before

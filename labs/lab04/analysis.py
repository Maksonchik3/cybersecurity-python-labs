"""Перевірка відповіді NVD і правило відбору за варіантом.

Функції працюють лише з аргументами: не читають файлів, не звертаються до
мережі, нічого не друкують і не змінюють отриманих даних.
"""

from typing import Any, NamedTuple

CVSS_VERSION = "3.1"
REJECTED = "Rejected"


class Rule(NamedTuple):
    """Правило: score >= threshold і cvssData[field] == expected."""

    threshold: float
    field: str
    expected: str


RULES = {
    1: Rule(7.0, "attackVector", "NETWORK"),
    2: Rule(8.0, "attackComplexity", "LOW"),
    3: Rule(7.0, "privilegesRequired", "NONE"),
    4: Rule(8.0, "userInteraction", "NONE"),
    5: Rule(7.0, "confidentialityImpact", "HIGH"),
    6: Rule(7.0, "integrityImpact", "HIGH"),
    7: Rule(7.0, "availabilityImpact", "HIGH"),
    8: Rule(9.0, "scope", "CHANGED"),
    9: Rule(5.0, "attackVector", "LOCAL"),
    10: Rule(6.0, "privilegesRequired", "LOW"),
    11: Rule(6.0, "userInteraction", "REQUIRED"),
    12: Rule(6.0, "confidentialityImpact", "LOW"),
    13: Rule(6.0, "integrityImpact", "LOW"),
    14: Rule(6.0, "availabilityImpact", "LOW"),
    15: Rule(8.0, "attackComplexity", "HIGH"),
}

LEVELS = ("NONE", "LOW", "HIGH")
ALLOWED_VALUES = {
    "attackVector": ("NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"),
    "attackComplexity": ("LOW", "HIGH"),
    "privilegesRequired": LEVELS,
    "userInteraction": ("NONE", "REQUIRED"),
    "scope": ("UNCHANGED", "CHANGED"),
    "confidentialityImpact": LEVELS,
    "integrityImpact": LEVELS,
    "availabilityImpact": LEVELS,
}


def _require(value: Any, expected_type: type, name: str) -> Any:
    """Повернути значення потрібного типу або підняти ValueError."""
    if not isinstance(value, expected_type):
        raise ValueError(f"{name}: очікується {expected_type.__name__}")
    return value


def _optional_text(source: dict[str, Any], key: str) -> str | None:
    """Прочитати необов'язковий непорожній рядок."""
    if key not in source:
        return None
    value = _require(source[key], str, key)
    if not value.strip():
        raise ValueError(f"{key}: рядок порожній")
    return value


def _english_description(cve: dict[str, Any]) -> str | None:
    """Знайти перший непорожній опис англійською."""
    found = None
    for item in _require(cve.get("descriptions", []), list, "descriptions"):
        _require(item, dict, "descriptions[]")
        lang = _require(item.get("lang"), str, "descriptions[].lang")
        text = _require(item.get("value"), str, "descriptions[].value")
        if found is None and lang == "en" and text.strip():
            found = text
    return found


def _select_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибрати першу оцінку Primary, а без неї — першу у списку."""
    metrics = _require(cve.get("metrics", {}), dict, "metrics")
    items = _require(metrics.get("cvssMetricV31", []), list, "cvssMetricV31")
    for item in items:
        _require(item, dict, "cvssMetricV31[]")
    primary = (item for item in items if item.get("type") == "Primary")
    return next(primary, items[0] if items else None)


def _read_score(cvss: dict[str, Any]) -> int | float | None:
    """Прочитати baseScore: число від 0 до 10, але не bool."""
    if "baseScore" not in cvss:
        return None
    score = cvss["baseScore"]
    if isinstance(score, bool) or not isinstance(score, int | float):
        raise ValueError("baseScore: очікується число")
    # NaN і нескінченності теж не проходять це порівняння.
    if not 0 <= score <= 10:
        raise ValueError("baseScore: очікується скінченне число від 0 до 10")
    return score


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевірити відповідь NVD і повернути внутрішній запис.

    Повертає None, якщо запису немає, інакше словник із ключами:
        vuln_status — статус NVD або None;
        description — перший непорожній англійський опис або None;
        metric — None, якщо оцінки v3.1 немає або її не слід аналізувати
            (статус відсутній чи Rejected), інакше словник із ключами
            version, score, source, vector (значення або None) та cvss —
            вихідний об'єкт cvssData для перевірки поля варіанта.

    Піднімає ValueError, якщо наявні дані порушують очікувану структуру.
    """
    _require(payload, dict, "відповідь")
    items = _require(payload.get("vulnerabilities"), list, "vulnerabilities")
    if not items:
        return None
    if len(items) > 1:
        raise ValueError("vulnerabilities: очікується не більше 1 елемента")
    item = _require(items[0], dict, "vulnerabilities[0]")
    cve = _require(item.get("cve"), dict, "cve")
    if cve.get("id") != cve_id:
        raise ValueError("cve.id не збігається із запитаним ідентифікатором")

    record = {
        "vuln_status": _optional_text(cve, "vulnStatus"),
        "description": _english_description(cve),
        "metric": None,
    }
    if record["vuln_status"] in (None, REJECTED):
        return record
    metric = _select_metric(cve)
    if metric is not None:
        cvss = _require(metric.get("cvssData"), dict, "cvssData")
        version = _optional_text(cvss, "version")
        if version not in (None, CVSS_VERSION):
            raise ValueError(f"version: очікується {CVSS_VERSION}")
        record["metric"] = {
            "version": version,
            "score": _read_score(cvss),
            "source": _optional_text(metric, "source"),
            "vector": _optional_text(cvss, "vectorString"),
            "cvss": cvss,
        }
    return record


def _read_observed(cvss: dict[str, Any], field: str) -> str | None:
    """Прочитати поле варіанта; відсутнє поле означає брак даних."""
    if field not in cvss:
        return None
    value = cvss[field]
    if value not in ALLOWED_VALUES[field]:
        raise ValueError(f"{field}: недопустиме значення")
    return value


def _decide(
    record: dict[str, Any] | None,
    score: float | None,
    observed: str | None,
    rule: Rule,
) -> str:
    """Визначити стан звіту в порядку, заданому в роботі."""
    if record is None:
        return "not_found"
    if record["vuln_status"] == REJECTED:
        return "rejected"
    if score is None or observed is None:
        return "insufficient_data"
    if score >= rule.threshold and observed == rule.expected:
        return "review"
    return "other"


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосувати правило варіанта та скласти звіт з усіма ключами."""
    if variant not in RULES:
        raise ValueError(f"Невідомий варіант: {variant}")
    rule = RULES[variant]
    found = record or {}
    metric = found.get("metric") or {}
    score = metric.get("score")
    observed = _read_observed(metric.get("cvss", {}), rule.field)
    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": found.get("description"),
        "vuln_status": found.get("vuln_status"),
        "cvss_version": metric.get("version"),
        "score": score,
        "score_source": metric.get("source"),
        "vector": metric.get("vector"),
        "rule": rule._asdict(),
        "observed": observed,
        "decision": _decide(record, score, observed, rule),
    }

"""Завдання 2 (варіант 10): монітор термінів дії SSL/TLS сертифікатів.

Утиліта читає JSON-файл із даними сертифікатів (Domain, Issuer,
ValidFrom, ValidTo, KeyLength, SignatureAlgorithm), рахує кількість днів
до закінчення дії, виявляє прострочені й ті, що скоро закінчуються,
застарілі алгоритми підпису та короткі ключі, агрегує сертифікати за
видавцями і зберігає звіт у CSV або JSON.

Запуск через головний модуль:
    python -m labs.lab02.main analyze \
        --certs-data labs/lab02/data/data_v10/certificates.json
"""

import argparse
import csv
import json
import logging
import re
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

LOGGER = logging.getLogger("ssl_monitor")

DEFAULT_DAYS_WARNING = 30
REPORT_BASENAME = "ssl_expiry_report"
REPORT_FORMATS = ("json", "csv")
LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

EXIT_OK = 0
EXIT_INPUT_ERROR = 1

STATUS_OK = "OK"
STATUS_WARNING = "WARNING"
STATUS_EXPIRED = "EXPIRED"
STATUS_NOT_YET_VALID = "NOT_YET_VALID"

MIN_RSA_KEY_BITS = 2048
MIN_EC_KEY_BITS = 256

REQUIRED_FIELDS = (
    "domain",
    "issuer",
    "validFrom",
    "validTo",
    "keyLength",
    "signatureAlgorithm",
)

# MD2/MD4/MD5 та SHA-1 вважаються застарілими для підпису сертифікатів.
WEAK_SIGNATURE_RE = re.compile(
    r"(?<![a-z0-9])(?:md[245]|sha-?1)(?![0-9])", re.IGNORECASE
)
EC_ALGORITHM_RE = re.compile(r"ecdsa|^ec[-_]", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}",
    re.IGNORECASE,
)

CSV_FIELDS = (
    "domain",
    "issuer",
    "valid_from",
    "valid_to",
    "days_left",
    "status",
    "signature_algorithm",
    "weak_signature",
    "key_length",
    "weak_key",
    "findings",
)


class CertificateDataError(ValueError):
    """Запис сертифіката має некоректну структуру або значення."""


@dataclass(frozen=True)
class Certificate:
    """Дані одного сертифіката з вхідного файлу."""

    domain: str
    issuer: str
    valid_from: date
    valid_to: date
    key_length: int
    signature_algorithm: str

    @classmethod
    def from_dict(cls, raw: dict) -> "Certificate":
        """Створити сертифікат зі словника JSON із валідацією полів."""
        if not isinstance(raw, dict):
            raise CertificateDataError("запис має бути JSON-об'єктом")
        missing = [name for name in REQUIRED_FIELDS if name not in raw]
        if missing:
            raise CertificateDataError(f"відсутні поля: {', '.join(missing)}")

        domain = str(raw["domain"]).strip()
        if not DOMAIN_RE.fullmatch(domain):
            raise CertificateDataError(f"некоректний домен {domain!r}")

        key_length = raw["keyLength"]
        if isinstance(key_length, bool) or not isinstance(key_length, int):
            raise CertificateDataError("keyLength має бути цілим числом")
        if key_length <= 0:
            raise CertificateDataError("keyLength має бути додатним")

        valid_from = parse_date(raw["validFrom"], "validFrom")
        valid_to = parse_date(raw["validTo"], "validTo")
        if valid_to < valid_from:
            raise CertificateDataError("validTo раніше за validFrom")

        return cls(
            domain=domain,
            issuer=str(raw["issuer"]).strip() or "Unknown",
            valid_from=valid_from,
            valid_to=valid_to,
            key_length=key_length,
            signature_algorithm=str(raw["signatureAlgorithm"]).strip(),
        )


@dataclass
class CertificateAudit:
    """Результат перевірки одного сертифіката."""

    certificate: Certificate
    days_left: int
    status: str
    weak_signature: bool
    weak_key: bool
    findings: list[str] = field(default_factory=list)

    @property
    def has_problems(self) -> bool:
        """Чи є в сертифіката хоча б одна проблема."""
        return bool(self.findings)

    def to_row(self) -> dict:
        """Перетворити результат на плаский словник для звіту."""
        cert = self.certificate
        return {
            "domain": cert.domain,
            "issuer": cert.issuer,
            "valid_from": cert.valid_from.isoformat(),
            "valid_to": cert.valid_to.isoformat(),
            "days_left": self.days_left,
            "status": self.status,
            "signature_algorithm": cert.signature_algorithm,
            "weak_signature": self.weak_signature,
            "key_length": cert.key_length,
            "weak_key": self.weak_key,
            "findings": "; ".join(self.findings),
        }


def parse_date(value, field_name: str) -> date:
    """Розібрати дату у форматі YYYY-MM-DD або ISO 8601 (з часом)."""
    if not isinstance(value, str) or not value.strip():
        raise CertificateDataError(f"{field_name}: порожня дата")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as error:
        raise CertificateDataError(
            f"{field_name}: некоректна дата {value!r}"
        ) from error
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc)
    return parsed.date()


def is_weak_signature(algorithm: str) -> bool:
    """Перевірити алгоритм підпису на MD5/SHA-1 тощо за допомогою re."""
    return bool(WEAK_SIGNATURE_RE.search(algorithm))


def is_weak_key(certificate: Certificate) -> bool:
    """Перевірити довжину ключа з урахуванням типу (RSA або EC)."""
    if EC_ALGORITHM_RE.search(certificate.signature_algorithm):
        return certificate.key_length < MIN_EC_KEY_BITS
    return certificate.key_length < MIN_RSA_KEY_BITS


def load_certificates(path: Path) -> tuple[list[Certificate], list[str]]:
    """Прочитати JSON-файл і повернути коректні сертифікати та помилки.

    Raises:
        FileNotFoundError: файлу немає.
        json.JSONDecodeError: файл не є коректним JSON.
        CertificateDataError: верхній рівень JSON не є списком.

    """
    with path.open(encoding="utf-8") as file:
        data = json.load(file)
    if isinstance(data, dict) and "certificates" in data:
        data = data["certificates"]
    if not isinstance(data, list):
        raise CertificateDataError("очікується список сертифікатів")

    certificates: list[Certificate] = []
    errors: list[str] = []
    for index, raw in enumerate(data, start=1):
        try:
            certificates.append(Certificate.from_dict(raw))
        except CertificateDataError as error:
            message = f"Запис #{index}: {error}"
            errors.append(message)
            LOGGER.error("Skipping invalid record. %s", message)
    return certificates, errors


def audit_certificate(
    certificate: Certificate, as_of: date, days_warning: int
) -> CertificateAudit:
    """Визначити статус сертифіката на дату as_of."""
    remaining: timedelta = certificate.valid_to - as_of
    days_left = remaining.days
    findings: list[str] = []

    if remaining < timedelta(0):
        status = STATUS_EXPIRED
        findings.append(f"expired {-days_left} day(s) ago")
    elif as_of < certificate.valid_from:
        status = STATUS_NOT_YET_VALID
        findings.append(f"not valid before {certificate.valid_from}")
    elif remaining <= timedelta(days=days_warning):
        status = STATUS_WARNING
        findings.append(f"expires in {days_left} day(s) (<= {days_warning})")
    else:
        status = STATUS_OK

    weak_signature = is_weak_signature(certificate.signature_algorithm)
    if weak_signature:
        findings.append(
            f"weak signature algorithm {certificate.signature_algorithm}"
        )
    weak_key = is_weak_key(certificate)
    if weak_key:
        findings.append(f"short key {certificate.key_length} bit")

    return CertificateAudit(
        certificate=certificate,
        days_left=days_left,
        status=status,
        weak_signature=weak_signature,
        weak_key=weak_key,
        findings=findings,
    )


def audit_all(
    certificates: list[Certificate], as_of: date, days_warning: int
) -> list[CertificateAudit]:
    """Перевірити всі сертифікати; найтерміновіші — першими."""
    audits = [
        audit_certificate(cert, as_of, days_warning) for cert in certificates
    ]
    return sorted(audits, key=lambda audit: audit.days_left)


def issuer_statistics(certificates: list[Certificate]) -> Counter:
    """Порахувати сертифікати за видавцями."""
    return Counter(cert.issuer for cert in certificates)


def build_summary(audits: list[CertificateAudit], invalid: int) -> dict:
    """Зібрати підсумкову статистику перевірки."""
    statuses = Counter(audit.status for audit in audits)
    return {
        "total_valid_records": len(audits),
        "invalid_records": invalid,
        "ok": statuses[STATUS_OK],
        "warning": statuses[STATUS_WARNING],
        "expired": statuses[STATUS_EXPIRED],
        "not_yet_valid": statuses[STATUS_NOT_YET_VALID],
        "weak_signature": sum(audit.weak_signature for audit in audits),
        "weak_key": sum(audit.weak_key for audit in audits),
    }


def print_status_table(audits: list[CertificateAudit]) -> None:
    """Вивести таблицю статусів сертифікатів."""
    rows = []
    for audit in audits:
        cert = audit.certificate
        algorithm = cert.signature_algorithm
        if audit.weak_signature:
            algorithm += " (WEAK)"
        key = f"{cert.key_length} bit" + (" (WEAK)" if audit.weak_key else "")
        rows.append(
            (
                cert.domain,
                cert.issuer,
                f"{audit.days_left} days",
                audit.status,
                algorithm,
                key,
            )
        )
    headers = (
        "Domain",
        "Issuer",
        "Days Left",
        "Status",
        "Signature Alg",
        "Key",
    )
    widths = [
        max(len(str(row[col])) for row in [headers, *rows])
        for col in range(len(headers))
    ]
    align = ("<", "<", ">", "<", "<", "<")

    def render(values) -> str:
        cells = [
            f"{value:{side}{width}}"
            for value, side, width in zip(values, align, widths, strict=True)
        ]
        return "  ".join(cells).rstrip()

    print("\n=== Certificate Expiry & Safety Status ===")
    header_line = render(headers)
    print(header_line)
    print("-" * len(header_line))
    for row in rows:
        print(render(row))


def print_issuer_statistics(issuers: Counter) -> None:
    """Вивести кількість сертифікатів від кожного видавця."""
    print("\n=== Issuer Statistics ===")
    width = max((len(name) for name in issuers), default=0)
    for issuer, count in issuers.most_common():
        print(f"{issuer:<{width}} : {count}")


def log_alerts(
    audits: list[CertificateAudit], summary: dict, days_warning: int
) -> None:
    """Надіслати попередження про проблемні сертифікати в журнал."""
    problems = [audit for audit in audits if audit.has_problems]
    if problems:
        print("\n=== Security Alerts ===", flush=True)
    for audit in problems:
        LOGGER.warning(
            "%s [%s]: %s",
            audit.certificate.domain,
            audit.status,
            "; ".join(audit.findings),
        )

    if summary["expired"] or summary["warning"]:
        LOGGER.warning(
            "%d certificate(s) EXPIRED! %d certificate(s) expiring within "
            "%d days!",
            summary["expired"],
            summary["warning"],
            days_warning,
        )
    if summary["weak_signature"] or summary["weak_key"]:
        LOGGER.warning(
            "%d certificate(s) with weak signature algorithm, "
            "%d with short key!",
            summary["weak_signature"],
            summary["weak_key"],
        )
    if not problems:
        LOGGER.info("No certificate problems detected.")


def save_report(
    path: Path,
    report_format: str,
    audits: list[CertificateAudit],
    metadata: dict,
) -> None:
    """Зберегти звіт у JSON (повний) або CSV (рядок на сертифікат)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = [audit.to_row() for audit in audits]
    if report_format == "csv":
        with path.open("w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(rows)
        return
    report = {**metadata, "certificates": rows}
    path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def positive_int(value: str) -> int:
    """Тип argparse: ціле число, більше за нуль."""
    try:
        number = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"очікується ціле число, отримано {value!r}"
        ) from error
    if number <= 0:
        raise argparse.ArgumentTypeError("значення має бути більше за 0")
    return number


def iso_date(value: str) -> date:
    """Тип argparse: дата у форматі YYYY-MM-DD."""
    try:
        return date.fromisoformat(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(
            f"очікується дата YYYY-MM-DD, отримано {value!r}"
        ) from error


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Додати аргументи командного рядка утиліти до парсера."""
    parser.add_argument(
        "--certs-data",
        required=True,
        type=Path,
        help="шлях до JSON-файлу з даними сертифікатів",
    )
    parser.add_argument(
        "--days-warning",
        type=positive_int,
        default=DEFAULT_DAYS_WARNING,
        help="поріг попередження в днях (типово: %(default)s)",
    )
    parser.add_argument(
        "--output-report",
        type=Path,
        help=(
            "шлях до звіту (типово: ssl_expiry_report.<format> поруч "
            "із вхідним файлом)"
        ),
    )
    parser.add_argument(
        "--format",
        choices=REPORT_FORMATS,
        help="формат звіту: json або csv (типово: за розширенням, "
        "інакше json)",
    )
    parser.add_argument(
        "--as-of",
        type=iso_date,
        help="дата перевірки YYYY-MM-DD (типово: сьогодні за UTC)",
    )
    parser.add_argument(
        "--log-level",
        choices=LOG_LEVELS,
        default="INFO",
        help="рівень логування (типово: %(default)s)",
    )


def resolve_output(args: argparse.Namespace) -> tuple[Path, str]:
    """Визначити шлях і формат звіту з аргументів."""
    output = args.output_report
    report_format = args.format
    if report_format is None:
        suffix = output.suffix.lower() if output else ""
        report_format = "csv" if suffix == ".csv" else "json"
    if output is None:
        name = f"{REPORT_BASENAME}.{report_format}"
        output = args.certs_data.parent / name
    return output, report_format


def configure_logging(level: str) -> None:
    """Налаштувати формат журналу утиліти."""
    logging.basicConfig(
        level=getattr(logging, level),
        format="[%(levelname)s] %(message)s",
        force=True,
    )


def run(args: argparse.Namespace) -> int:
    """Виконати аналіз за розібраними аргументами; повернути код виходу."""
    configure_logging(args.log_level)
    as_of = args.as_of or datetime.now(timezone.utc).date()
    output, report_format = resolve_output(args)

    LOGGER.info("Loading SSL certificates data from %s...", args.certs_data)
    try:
        certificates, errors = load_certificates(args.certs_data)
    except FileNotFoundError:
        LOGGER.error("File not found: %s", args.certs_data)
        return EXIT_INPUT_ERROR
    except PermissionError:
        LOGGER.error("Permission denied: %s", args.certs_data)
        return EXIT_INPUT_ERROR
    except json.JSONDecodeError as error:
        LOGGER.error("Invalid JSON in %s: %s", args.certs_data, error)
        return EXIT_INPUT_ERROR
    except CertificateDataError as error:
        LOGGER.error("Invalid data structure: %s", error)
        return EXIT_INPUT_ERROR
    except OSError as error:
        LOGGER.error("Cannot read %s: %s", args.certs_data, error)
        return EXIT_INPUT_ERROR

    if not certificates:
        LOGGER.error("No valid certificate records found.")
        return EXIT_INPUT_ERROR

    LOGGER.info(
        "Audited %d domain certificates (as of %s, warning threshold: "
        "%d days).",
        len(certificates),
        as_of,
        args.days_warning,
    )
    audits = audit_all(certificates, as_of, args.days_warning)
    issuers = issuer_statistics(certificates)
    summary = build_summary(audits, len(errors))

    print_status_table(audits)
    print_issuer_statistics(issuers)
    log_alerts(audits, summary, args.days_warning)

    metadata = {
        "generated_at": datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        ),
        "source": args.certs_data.as_posix(),
        "as_of": as_of.isoformat(),
        "days_warning": args.days_warning,
        "summary": summary,
        "issuers": dict(issuers.most_common()),
        "invalid_records": errors,
    }
    try:
        save_report(output, report_format, audits, metadata)
    except OSError as error:
        LOGGER.error("Cannot write report %s: %s", output, error)
        return EXIT_INPUT_ERROR
    LOGGER.info("Report saved to %s", output.as_posix())
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """Запустити утиліту як самостійний модуль."""
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab02.task2",
        description="Монітор термінів дії SSL/TLS сертифікатів",
    )
    add_arguments(parser)
    return run(parser.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())

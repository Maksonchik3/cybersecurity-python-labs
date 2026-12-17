# Лабораторна робота №2 — консольні утиліти для задач кібербезпеки

**Студент:** Хрептик Максим Андрійович, група КБ-202
**Варіант:** 10 (номер у списку 25 → 25 − 15 = 10) — *Монітор термінів дії SSL/TLS сертифікатів*

## Встановлення

Усі команди виконуються з кореня репозиторію `cybersecurity-python-labs`.

```bash
python -m venv .venv
# Windows (PowerShell):  .\.venv\Scripts\Activate.ps1
# Windows (cmd):         .venv\Scripts\activate
# Linux/macOS:           source .venv/bin/activate
pip install -r requirements.txt
```

Потрібен Python 3.10 або новіший. Утиліта використовує лише стандартну
бібліотеку; `ruff` потрібен для перевірки стилю.

## Структура

```
labs/lab02/
├── __init__.py
├── main.py          # команди demo та analyze (argparse, підкоманди)
├── task1.py         # User, Admin, Session, AuditRecord, AuditLog, UserAccount
├── task2.py         # монітор SSL/TLS сертифікатів (варіант 10)
├── README.md
└── data/
    └── data_v10/
        └── certificates.json   # вхідний файл із lab2_data.zip
```

З архіву `lab2_data.zip` використано каталог `data/data_v10/` без змін:
він містить один файл `certificates.json` — список із 8 сертифікатів з
полями `domain`, `issuer`, `validFrom`, `validTo`, `keyLength`,
`signatureAlgorithm`.

## Завдання 1 — демонстрація класів

```bash
python -m labs.lab02.main demo
```

Показує успішний і невдалий вхід, зміну email із валідацією, доступ через
`account["key"]`, права адміністратора, завершення сеансу за тайм-аутом,
вихід із системи та записи `AuditLog`. Модуль `task1.py` нічого не
виконує під час імпорту.

## Завдання 2 — аналіз сертифікатів

```bash
# аналіз на сьогоднішню дату, JSON-звіт поруч із вхідним файлом
python -m labs.lab02.main analyze --certs-data labs/lab02/data/data_v10/certificates.json

# аналіз на дату з набору даних (27.09.2026), CSV-звіт
python -m labs.lab02.main analyze --certs-data labs/lab02/data/data_v10/certificates.json --as-of 2026-09-27 --format csv

# інший поріг і шлях звіту
python -m labs.lab02.main analyze --certs-data labs/lab02/data/data_v10/certificates.json --days-warning 60 --output-report labs/lab02/data/data_v10/ssl_expiry_report.json
```

### Параметри CLI

| Параметр | Обов'язковий | Опис |
|---|---|---|
| `--certs-data PATH` | так | JSON-файл зі списком сертифікатів |
| `--days-warning N` | ні | поріг попередження в днях, ціле > 0 (типово 30) |
| `--output-report PATH` | ні | шлях до звіту (типово `ssl_expiry_report.<format>` поруч із вхідним файлом) |
| `--format {json,csv}` | ні | формат звіту; якщо не задано — за розширенням `--output-report`, інакше `json` |
| `--as-of YYYY-MM-DD` | ні | дата, на яку виконується перевірка (типово — сьогодні за UTC) |
| `--log-level` | ні | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL` (типово `INFO`) |

### Що перевіряється

* **Строк дії:** `days_left = validTo − дата перевірки` (`timedelta`).
  `EXPIRED` — строк минув, `WARNING` — до кінця ≤ `--days-warning` днів,
  `NOT_YET_VALID` — сертифікат ще не почав діяти, інакше `OK`.
* **Алгоритм підпису:** регулярний вираз виявляє MD2/MD4/MD5 та SHA-1
  (наприклад, `sha1WithRSAEncryption`, `md5WithRSAEncryption`).
* **Довжина ключа:** RSA < 2048 біт або EC < 256 біт — слабкий ключ.
* **Видавці:** кількість сертифікатів за `issuer` (`collections.Counter`).
* **Сповіщення:** кожна проблема — через `logging.warning`.

### Поведінка при помилках

| Ситуація | Реакція | Код виходу |
|---|---|---|
| файл не знайдено / немає доступу | `[ERROR] File not found: ...` | 1 |
| файл не є коректним JSON | `[ERROR] Invalid JSON ...` з позицією помилки | 1 |
| окремий запис некоректний (немає полів, хибна дата, домен, ключ) | запис пропускається, `[ERROR] Skipping invalid record...`, решта аналізується | 0 |
| жодного коректного запису | `[ERROR] No valid certificate records found.` | 1 |
| неможливо записати звіт | `[ERROR] Cannot write report ...` | 1 |
| некоректні аргументи (`--days-warning -5`, `--format xml`, `--as-of 27.09.2026`) | повідомлення argparse | 2 |

## Перевірка стилю

```bash
ruff check .
ruff format --check .
```

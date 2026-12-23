# Лабораторна робота №4 — клієнт NVD API та автоматизовані тести

**Студент:** Хрептик Максим Андрійович, група КБ-202
**Варіант:** 10 — низькі потрібні попередні привілеї

Утиліта знаходить запис CVE у NVD або читає збережену відповідь і формує
JSON-звіт. Стан `review` означає, що `baseScore >= 6.0` і
`privilegesRequired == "LOW"` у тій самій оцінці CVSS v3.1.

## Встановлення

Потрібен Python 3.12 або новіший. Команди виконуються з кореня репозиторію.

```bash
python -m venv .venv
# Windows (PowerShell):  .\\.venv\\Scripts\\Activate.ps1
# Linux/macOS:           source .venv/bin/activate
pip install -r requirements.txt
```

## Запуск

```bash
# локальний режим, без мережі
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
# один запит до NVD
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ NVD необов'язковий. Якщо змінна середовища `NVD_API_KEY` непорожня,
він передається в заголовку `apiKey`. У файлах проєкту ключ не зберігається.

## Звіт

У stdout виводиться один JSON-об'єкт із ключами `cve_id`, `variant`,
`description`, `vuln_status`, `cvss_version`, `score`, `score_source`,
`vector`, `rule`, `observed`, `decision`. Відсутні значення — `null`.

| `decision` | Умова |
|---|---|
| `not_found` | запис не знайдено |
| `rejected` | статус запису `Rejected` |
| `insufficient_data` | немає статусу, оцінки v3.1 (зокрема `baseScore`) або поля варіанта |
| `review` | виконано обидві умови правила |
| `other` | даних достатньо, але правило не виконується |

`other` та `insufficient_data` не означають, що вразливість безпечна.

| Код | Значення |
|---|---|
| 0 | звіт сформовано |
| 1 | помилка отримання, читання або перевірки даних (пояснення у stderr) |
| 2 | неправильні аргументи або номер варіанта |

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: фікстура `isolated_environment` забороняє
справжні запити Requests.

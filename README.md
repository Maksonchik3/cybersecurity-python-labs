# cybersecurity-python-labs

Лабораторні роботи з Python для задач кібербезпеки.

**Студент:** Хрептик Максим Андрійович, група КБ-202, варіант 10
(номер у списку 25; варіантів 15, тому 25 − 15 = 10).

| ЛР | Тема | Запуск |
|---|---|---|
| [№1](labs/lab01) | Основи Python, Git та стандарти стилю коду | `python -m labs.lab01.main` |
| [№2](labs/lab02) | Консольні утиліти для задач кібербезпеки (монітор SSL/TLS сертифікатів) | `python -m labs.lab02.main demo` / `analyze` |
| [№3](labs/lab03) | Вебзастосунок на FastAPI та SQLite | `python -m labs.lab03.seed`, `uvicorn labs.lab03.main:app` |
| [№4](labs/lab04) | Клієнт NVD API та автоматизовані тести | `python -m labs.lab04.main --cve ...` |
| [№5](labs/lab05) | Парсинг HTML та аналіз даних | `python -m labs.lab05.main --input-dir ... --output-dir ...` |

## Підготовка середовища

Для ЛР №4 і №5 потрібен Python 3.12 або новіший.

```bash
python -m venv .venv
# Windows (PowerShell):  .\.venv\Scripts\Activate.ps1
# Linux/macOS:           source .venv/bin/activate
pip install -r requirements.txt
```

Усі модулі запускаються з кореня репозиторію через `python -m ...`.

## Перевірка коду

```bash
ruff check .
ruff format --check .
python -m pytest labs -q
```

Налаштування Ruff — у файлі `ruff.toml` (довжина рядка 79 символів,
правила PEP-8, імпорти, іменування, docstring, складність функцій).

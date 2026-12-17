# cybersecurity-python-labs

Лабораторні роботи з Python для задач кібербезпеки.

**Студент:** Хрептик Максим Андрійович, група КБ-202, варіант 10
(номер у списку 25; варіантів 15, тому 25 − 15 = 10).

| ЛР | Тема | Запуск |
|---|---|---|
| [№1](labs/lab01) | Основи Python, Git та стандарти стилю коду | `python -m labs.lab01.main` |
| [№2](labs/lab02) | Консольні утиліти для задач кібербезпеки (монітор SSL/TLS сертифікатів) | `python -m labs.lab02.main demo` / `analyze` |

## Підготовка середовища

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
```

Налаштування Ruff — у файлі `ruff.toml` (довжина рядка 79 символів,
правила PEP-8, імпорти, іменування, docstring, складність функцій).

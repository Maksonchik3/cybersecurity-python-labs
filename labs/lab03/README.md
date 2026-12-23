# Лабораторна робота №3 — вебзастосунок на FastAPI та SQLite

**Студент:** Хрептик Максим Андрійович, група КБ-202
**Варіант:** 10 — *Облік навантаження серверних ресурсів*

Сервіс зберігає вимірювання використання серверних ресурсів.

| Поле | Зміст |
|---|---|
| `category_id` | ресурс: `cpu`, `memory`, `disk` |
| `value` | використання ресурсу, % (від 0 до 100 включно) |
| `status` | стан перевірки: `new`, `in_progress`, `done` |

Поріг високого навантаження — 80 %.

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
python -m labs.lab03.seed
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

`seed` створює `data/lab3.sqlite3` за `schema.sql` і додає 3 категорії та
8 записів. Повторний запуск даних не змінює. Щоб почати спочатку, зупиніть
сервер і видаліть `labs/lab03/data/lab3.sqlite3`.

Swagger UI: <http://127.0.0.1:8000/docs>, OpenAPI-схема:
<http://127.0.0.1:8000/openapi.json>.

## Приклади запитів (Bash)

```bash
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
# записи з навантаженням від порога
curl -i "http://127.0.0.1:8000/records?min_value=80"
# два фільтри та сторінка
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&limit=5&offset=0"
# створення → 201
curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V10-TEST","title":"Навчальне вимірювання","category_id":1,"value":72.5,"status":"new"}'
# пакет із дублікатом → 409, жоден запис не зберігається
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V10-ROLLBACK","title":"Перший елемент","category_id":1,"value":40.0,"status":"new"},{"code":"V10-01","title":"Дублікат коду","category_id":2,"value":50.0,"status":"new"}]'
```

У Windows ці запити зручно виконати через Swagger UI.

## Модулі

| Файл | Призначення |
|---|---|
| `main.py` | застосунок, ініціалізація таблиць, перетворення помилок на HTTP-коди |
| `routers/` | маршрути категорій і записів |
| `schemas.py` | Pydantic-моделі |
| `repository.py` | параметризовані SQL-запити та транзакції |
| `database.py`, `schema.sql` | з'єднання та схема бази |
| `seed.py`, `data/seed.json` | початкові дані |
| `config.py` | одиниця, межі та поріг варіанта |

## Перевірка стилю

```bash
ruff check labs/lab03
ruff format --check labs/lab03
```

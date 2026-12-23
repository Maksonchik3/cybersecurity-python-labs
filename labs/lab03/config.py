"""Налаштування варіанта 10: навантаження серверних ресурсів."""

TITLE = "Облік навантаження серверних ресурсів"
UNIT = "percent"
VALUE_MIN = 0.0
VALUE_MAX = 100.0
THRESHOLD = 80.0

DESCRIPTION = (
    "Сервіс обліку вимірювань використання серверних ресурсів "
    "(варіант 10).\n\n"
    "* **Категорія** — ресурс: `cpu`, `memory`, `disk`.\n"
    f"* **value** — використання ресурсу у відсотках (`{UNIT}`), "
    f"від {VALUE_MIN:g} до {VALUE_MAX:g} включно.\n"
    "* **status** — стан перевірки спостереження: "
    "`new`, `in_progress`, `done`.\n"
    f"* **Поріг** високого навантаження — {THRESHOLD:g} %. Такі записи "
    f"повертає `GET /records?min_value={THRESHOLD:g}`."
)

# Найбільше ціле, яке SQLite зберігає в стовпці INTEGER.
MAX_SQLITE_INTEGER = 2**63 - 1

SEED_CATEGORIES = 3
SEED_RECORDS = 8

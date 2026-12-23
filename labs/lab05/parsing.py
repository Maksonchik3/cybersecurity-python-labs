"""Розбір HTML-сторінки: картки вимірювань → первинні записи."""

from typing import Any

from bs4 import BeautifulSoup, Tag

CONTAINER_SELECTOR = "main#measurements"
CARD_SELECTOR = "article.measurement"


class PageStructureError(ValueError):
    """На сторінці немає очікуваного контейнера або карток."""


def _text(card: Tag, selector: str) -> str:
    """Повернути текст поля картки або порожній рядок, якщо поля немає."""
    element = card.select_one(selector)
    return "" if element is None else element.get_text(" ", strip=True)


def _attribute(element: Tag | None, name: str) -> str:
    """Повернути атрибут без крайніх пробілів або порожній рядок."""
    return "" if element is None else str(element.get(name, "")).strip()


def parse_page(html: str, source_file: str) -> list[dict[str, Any]]:
    """Виділити первинні записи з тексту HTML.

    Усі поля, крім card_index, лишаються рядками. Функція не читає файлів і
    не перевіряє числа. Якщо контейнера або карток немає, піднімає
    PageStructureError.
    """
    soup = BeautifulSoup(html, "html.parser")
    container = soup.select_one(CONTAINER_SELECTOR)
    if container is None:
        raise PageStructureError(
            f"{source_file}: немає контейнера {CONTAINER_SELECTOR}"
        )
    cards = container.select(CARD_SELECTOR)
    if not cards:
        raise PageStructureError(
            f"{source_file}: у контейнері немає карток {CARD_SELECTOR}"
        )
    return [
        {
            "source_file": source_file,
            "card_index": index,
            "record_id": _attribute(card, "data-id"),
            "observed_at": _attribute(card.select_one("time"), "datetime"),
            "group": _text(card, ".group"),
            "x": _text(card, ".x"),
            "y": _text(card, ".y"),
        }
        for index, card in enumerate(cards, start=1)
    ]

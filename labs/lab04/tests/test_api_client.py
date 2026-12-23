"""Тести HTTP-клієнта: підмінюється лише requests.get."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client

CVE_ID = "CVE-2099-10001"
FAKE_KEY = "fake-key-for-tests"


@pytest.fixture
def response(monkeypatch):
    """Підмінити requests.get успішною порожньою відповіддю."""
    fake = Mock(spec=requests.Response)
    fake.status_code = 200
    fake.json.return_value = {"vulnerabilities": []}
    fake.get = Mock(return_value=fake)
    monkeypatch.setattr(api_client.requests, "get", fake.get)
    return fake


def test_fetch_uses_expected_request(response):
    """Один запит містить cveId, таймаут і заборону перенаправлень."""
    assert api_client.fetch_response(CVE_ID) == {"vulnerabilities": []}
    response.get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_key_is_sent_only_in_header(response, monkeypatch):
    """Ключ передається заголовком apiKey, а не параметром URL."""
    monkeypatch.setenv("NVD_API_KEY", FAKE_KEY)
    api_client.fetch_response(CVE_ID)
    args, kwargs = response.get.call_args
    assert kwargs["headers"]["apiKey"] == FAKE_KEY
    assert FAKE_KEY not in str(args) + str(kwargs["params"])


@pytest.mark.parametrize(
    "value, expected",
    [
        (None, {"Accept": "application/json"}),
        ("", {"Accept": "application/json"}),
        ("   ", {"Accept": "application/json"}),
        (
            f"  {FAKE_KEY}\n",
            {"Accept": "application/json", "apiKey": FAKE_KEY},
        ),
    ],
)
def test_build_headers(monkeypatch, value, expected):
    """Порожній ключ ігнорується, непорожній очищується від пробілів."""
    if value is not None:
        monkeypatch.setenv("NVD_API_KEY", value)
    assert api_client.build_headers() == expected


def test_http_error_is_raised(response):
    """HTTP-помилка не перетворюється на порожній результат."""
    response.status_code = 404
    response.raise_for_status.side_effect = requests.HTTPError(
        response=response
    )
    with pytest.raises(requests.HTTPError):
        api_client.fetch_response(CVE_ID)
    response.json.assert_not_called()


@pytest.mark.parametrize("status", [204, 302])
def test_unexpected_status(response, status):
    """Перенаправлення та інші статуси, крім 200, не приймаються."""
    response.status_code = status
    with pytest.raises(api_client.UnexpectedStatusError) as caught:
        api_client.fetch_response(CVE_ID)
    assert caught.value.status_code == status


@pytest.mark.parametrize(
    "error", [requests.ConnectionError, requests.ReadTimeout]
)
def test_network_error_is_raised(response, error):
    """Мережевий виняток доходить до коду, який викликав клієнт."""
    response.get.side_effect = error("network")
    with pytest.raises(error):
        api_client.fetch_response(CVE_ID)


def test_invalid_json_is_raised(response):
    """Тіло, яке не є JSON, спричиняє помилку декодування."""
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON", "{", 1
    )
    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response(CVE_ID)

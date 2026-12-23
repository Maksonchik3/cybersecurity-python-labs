"""Тести командного інтерфейсу: файли, повідомлення та коди завершення."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE_ID = "CVE-2099-10001"


def test_local_file_makes_report_without_network(
    monkeypatch, capsys, sample_path
):
    """Локальний запуск друкує один JSON-звіт і не викликає клієнт."""
    fetch = Mock()
    monkeypatch.setattr(api_client, "fetch_response", fetch)
    code = main.main(["--cve", CVE_ID, "--input", str(sample_path)])
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert code == 0
    assert captured.err == ""
    assert report["variant"] == 10
    assert report["decision"] == "other"
    fetch.assert_not_called()


def test_local_file_reaches_review(capsys, tmp_path, payload, cvss):
    """Файл на межі порога дає review через усі частини програми."""
    cvss.update(baseScore=6.0, privilegesRequired="LOW")
    path = tmp_path / "response.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_remote_mode_uses_client(monkeypatch, capsys):
    """Без --input дані надходять від клієнта; not_found — успіх."""
    fetch = Mock(return_value={"vulnerabilities": []})
    monkeypatch.setattr(api_client, "fetch_response", fetch)
    assert main.main(["--cve", CVE_ID]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"
    fetch.assert_called_once_with(CVE_ID)


@pytest.mark.parametrize(
    "content, message",
    [
        (b"{", "некоректний JSON"),
        (b"\xff\xfe", "UTF-8"),
        (b"[]", "структури даних"),
    ],
)
def test_bad_file(capsys, tmp_path, content, message):
    """Непридатний файл завершує роботу кодом 1 без звіту."""
    path = tmp_path / "bad.json"
    path.write_bytes(content)
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert message in captured.err


def test_missing_file(capsys, tmp_path):
    """Відсутній файл завершує роботу кодом 1 із поясненням."""
    path = tmp_path / "missing.json"
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "не вдалося прочитати файл" in captured.err


@pytest.mark.parametrize(
    "error, message",
    [
        (requests.ConnectTimeout("secret"), "час очікування"),
        (requests.ConnectionError("secret"), "з'єднатися"),
        (requests.HTTPError("secret", response=Mock(status_code=503)), "503"),
        (requests.exceptions.JSONDecodeError("secret", "{", 1), "JSON"),
        (requests.exceptions.InvalidHeader("secret"), "не виконано"),
        (api_client.UnexpectedStatusError(302), "302"),
    ],
)
def test_remote_errors(monkeypatch, capsys, error, message):
    """Збій запиту пояснюється без тексту винятку, код завершення 1."""
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=error))
    assert main.main(["--cve", CVE_ID]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert message in captured.err
    assert "secret" not in captured.err


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--cve", "cve-2099-10001"],
        ["--cve", "CVE-2099-123"],
        ["--cve", "CVE-2099-10001x"],
        ["--cve", "CVE-2099-10001\n"],
        ["--cve", "CVE-٢٠٩٩-10001"],
    ],
)
def test_bad_arguments(capsys, argv):
    """Неправильний ідентифікатор завершує роботу кодом 2."""
    with pytest.raises(SystemExit) as caught:
        main.main(argv)
    assert caught.value.code == 2
    assert capsys.readouterr().out == ""


@pytest.mark.parametrize("variant", [0, 16, True, "10", 10.0, None])
def test_bad_variant(monkeypatch, capsys, sample_path, variant):
    """Неправильний номер варіанта завершує роботу кодом 2."""
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    assert main.main(["--cve", CVE_ID, "--input", str(sample_path)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "VARIANT_NUMBER" in captured.err

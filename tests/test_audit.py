import httpx
import pytest

from headerhawk import cli
from headerhawk.audit import audit_response
from headerhawk.cli import render_html, validate_url


def test_missing_headers_reduce_score():
    result = audit_response("https://example.com", {})
    assert result["score"] < 50
    assert any(f["id"] == "hsts" and not f["passed"] for f in result["findings"])


def test_good_headers():
    headers = {"Strict-Transport-Security": "max-age=31536000", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Permissions-Policy": "camera=()"}
    result = audit_response("https://example.com", headers, ["session=redacted; Secure; HttpOnly; SameSite=Lax"])
    assert result["score"] == 100
    assert "redacted" not in str(result)


def test_html_escapes_url():
    result = audit_response("https://example.com/?x=<script>", {})
    assert "<script>" not in render_html(result)


def test_url_rejects_credentials():
    with pytest.raises(ValueError):
        validate_url("https://user:pass@example.com")


def test_url_rejects_local_by_default():
    with pytest.raises(ValueError):
        validate_url("http://127.0.0.1")


def test_allow_private():
    validate_url("http://127.0.0.1", allow_private=True)


def test_redirect_location_is_not_reported_verbatim(monkeypatch):
    secret_location = "https://example.com/next?token=secret"
    transport = httpx.MockTransport(
        lambda request: httpx.Response(302, headers={"location": secret_location}, request=request)
    )
    real_client = httpx.Client

    def mock_client(*args, **kwargs):
        kwargs["transport"] = transport
        return real_client(*args, **kwargs)

    monkeypatch.setattr(cli, "validate_url", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(cli.httpx, "Client", mock_client)
    result = cli.fetch("https://example.com", timeout=1, allow_private=False)
    assert result["redirect_location_present"] is True
    assert secret_location not in str(result)

"""Cloudflare Web Analytics: token parsing, the beacon tag, the CSP, and the Settings card."""
import pytest

from core.analytics import BEACON_CONNECT_SRC, BEACON_SCRIPT_SRC, SETTING_KEY, parse_token
from models import AuditLog, Setting

# Shaped like a Cloudflare site token (32 hex chars); not a real one.
FAKE_TOKEN = "ab" * 16
BEACON_SRC = "https://static.cloudflareinsights.com/beacon.min.js"


def _directives(resp):
    csp = resp.headers.get("Content-Security-Policy", "")
    return {d.strip().split(" ", 1)[0]: d.strip().split() for d in csp.split(";") if d.strip()}


@pytest.fixture()
def analytics_off(app):
    """Start with analytics off, and leave it off for the rest of the session."""
    with app.app_context():
        Setting.set(SETTING_KEY, "")
    yield
    with app.app_context():
        Setting.set(SETTING_KEY, "")


@pytest.fixture()
def analytics_on(app, analytics_off):
    with app.app_context():
        Setting.set(SETTING_KEY, FAKE_TOKEN)


class TestParseToken:
    def test_bare_token(self):
        assert parse_token(FAKE_TOKEN) == FAKE_TOKEN

    def test_surrounding_whitespace_and_uppercase(self):
        assert parse_token(f"  {FAKE_TOKEN.upper()}\n") == FAKE_TOKEN

    def test_whole_snippet(self):
        snippet = (
            "<!-- Cloudflare Web Analytics --><script type='module' "
            f"src='{BEACON_SRC}' data-cf-beacon='{{\"token\": \"{FAKE_TOKEN}\"}}'></script>"
            "<!-- End Cloudflare Web Analytics -->"
        )
        assert parse_token(snippet) == FAKE_TOKEN

    @pytest.mark.parametrize("raw", [
        "",
        None,
        "not-a-token",
        FAKE_TOKEN[:-1],
        FAKE_TOKEN + "0",
        "zz" * 16,
        f"{FAKE_TOKEN}'><script>alert(1)</script>",
    ])
    def test_rejects_anything_else(self, raw):
        assert parse_token(raw) is None


class TestBeaconOff:
    def test_login_page_has_no_beacon(self, client, analytics_off):
        resp = client.get("/login")
        assert b"cloudflareinsights" not in resp.data

    def test_csp_does_not_name_cloudflare(self, client, analytics_off):
        resp = client.get("/login")
        assert "cloudflareinsights" not in resp.headers["Content-Security-Policy"]

    def test_malformed_saved_value_is_ignored(self, app, client, analytics_off):
        with app.app_context():
            Setting.set(SETTING_KEY, "'><script>alert(1)</script>")
        resp = client.get("/login")
        assert b"cloudflareinsights" not in resp.data
        assert b"alert(1)" not in resp.data
        assert "cloudflareinsights" not in resp.headers["Content-Security-Policy"]


class TestBeaconOn:
    def test_login_page_carries_the_beacon(self, client, analytics_on):
        html = client.get("/login").get_data(as_text=True)
        assert f'src="{BEACON_SRC}"' in html
        assert f"data-cf-beacon='{{\"token\": \"{FAKE_TOKEN}\"}}'" in html

    def test_signed_in_pages_carry_the_beacon(self, auth_client, analytics_on):
        html = auth_client.get("/settings/").get_data(as_text=True)
        assert html.count(BEACON_SRC) == 1

    def test_csp_allows_the_script_and_its_reporting_host(self, client, analytics_on):
        directives = _directives(client.get("/login"))
        # Each directive is a list of whole source tokens; compare them exactly
        # (not by substring) so a look-alike host could never satisfy the check.
        assert any(src == BEACON_SCRIPT_SRC for src in directives["script-src"])
        assert any(src == BEACON_CONNECT_SRC for src in directives["connect-src"])
        # Nothing else is loosened.
        assert "https:" not in directives["script-src"]
        assert "https:" not in directives["connect-src"]

    def test_csp_stays_strict_on_responses_without_the_beacon(self, client, analytics_on):
        resp = client.get("/static/esc.js")
        assert resp.status_code == 200
        assert "cloudflareinsights" not in resp.headers["Content-Security-Policy"]


class TestAnalyticsSettings:
    def test_save_token(self, app, auth_client, analytics_off):
        resp = auth_client.post("/settings/analytics", data={"cloudflare_analytics_token": FAKE_TOKEN})
        assert resp.status_code == 302
        with app.app_context():
            assert Setting.get(SETTING_KEY) == FAKE_TOKEN
            entry = AuditLog.query.filter_by(action="settings_analytics_save").order_by(AuditLog.id.desc()).first()
            assert entry is not None

    def test_save_pasted_snippet_stores_only_the_token(self, app, auth_client, analytics_off):
        snippet = f"<script src='{BEACON_SRC}' data-cf-beacon='{{\"token\": \"{FAKE_TOKEN}\"}}'></script>"
        auth_client.post("/settings/analytics", data={"cloudflare_analytics_token": snippet})
        with app.app_context():
            assert Setting.get(SETTING_KEY) == FAKE_TOKEN

    def test_blank_turns_it_off(self, app, auth_client, analytics_on):
        auth_client.post("/settings/analytics", data={"cloudflare_analytics_token": ""})
        with app.app_context():
            assert Setting.get(SETTING_KEY) == ""

    def test_invalid_value_is_rejected_and_keeps_the_saved_token(self, app, auth_client, analytics_on):
        resp = auth_client.post(
            "/settings/analytics",
            data={"cloudflare_analytics_token": "https://evil.example/beacon.js"},
            follow_redirects=True,
        )
        assert b"not a Cloudflare Web Analytics token" in resp.data
        with app.app_context():
            assert Setting.get(SETTING_KEY) == FAKE_TOKEN

    def test_requires_login(self, app, client, analytics_off):
        resp = client.post("/settings/analytics", data={"cloudflare_analytics_token": FAKE_TOKEN})
        assert resp.status_code == 302
        assert "/login" in resp.headers["Location"]
        with app.app_context():
            assert Setting.get(SETTING_KEY) == ""

    def test_settings_page_shows_the_saved_token(self, auth_client, analytics_on):
        html = auth_client.get("/settings/").get_data(as_text=True)
        assert f'value="{FAKE_TOKEN}"' in html

    def test_token_is_redacted_from_config_export(self, app, analytics_on):
        from core.config_backup import _looks_like_secret_key
        assert _looks_like_secret_key(SETTING_KEY)

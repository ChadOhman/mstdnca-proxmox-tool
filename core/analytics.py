"""Cloudflare Web Analytics (the JS beacon), off unless a site token is saved.

The token is the public value from the snippet Cloudflare hands out — it ends
up in every page's HTML — so it is stored in plain text. It is still validated
to the exact shape Cloudflare issues (32 hex characters) because it is written
into a ``<script>`` tag's attribute and decides whether the CSP is widened.
"""
import logging
import re

from flask import g

from models import Setting

logger = logging.getLogger(__name__)

SETTING_KEY = "cloudflare_analytics_token"

BEACON_SCRIPT_URL = "https://static.cloudflareinsights.com/beacon.min.js"
# CSP sources the beacon needs: the script's host, and the host it reports to.
BEACON_SCRIPT_SRC = "https://static.cloudflareinsights.com"
BEACON_CONNECT_SRC = "https://cloudflareinsights.com"

_TOKEN_RE = re.compile(r"^[0-9a-f]{32}$")
_SNIPPET_TOKEN_RE = re.compile(r"""["']token["']\s*:\s*["']([0-9a-fA-F]{32})["']""")


def parse_token(raw):
    """Return the site token from ``raw``, or None if there isn't a valid one.

    Accepts the bare token or the whole snippet pasted from the Cloudflare
    dashboard, so nobody has to pick the token out of the JSON by hand.
    """
    raw = (raw or "").strip()
    match = _SNIPPET_TOKEN_RE.search(raw)
    candidate = (match.group(1) if match else raw).lower()
    return candidate if _TOKEN_RE.match(candidate) else None


def saved_token():
    """The saved token, or None when analytics is off or the value is malformed."""
    value = Setting.get(SETTING_KEY, "") or ""
    return value if _TOKEN_RE.match(value) else None


def beacon_token():
    """Token for the page being rendered; called by ``_analytics.html``.

    Marks the request so the CSP is widened for this response only — pages
    that don't carry the beacon keep the strict policy. A database error must
    not take the page (or an error page) down with it, so it just means no
    beacon.
    """
    try:
        token = saved_token()
    except Exception:  # analytics must never break a page render
        logger.debug("Could not read the Cloudflare analytics token", exc_info=True)
        return None
    if token:
        g.cf_beacon_rendered = True
    return token


def beacon_rendered():
    """True when the response being built includes the beacon script."""
    return bool(g.get("cf_beacon_rendered"))

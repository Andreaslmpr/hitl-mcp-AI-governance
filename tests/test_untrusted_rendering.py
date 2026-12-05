"""Untrusted (agent-written) text must be escaped in every reviewer UI."""

from __future__ import annotations

import re
from pathlib import Path

from app import slack
from app.slack import escape_mrkdwn

INDEX_HTML = Path(__file__).resolve().parents[1] / "app" / "index.html"

UNTRUSTED_FIELDS = (
    "id|agent_id|intent|priority|context_message|blast_radius|handled_by|status"
    "|rule|detail|explanation|canonical_intent"
)


def test_dashboard_never_interpolates_untrusted_fields_raw():
    """Static guard: `${req.intent}` etc. must always go through esc()."""
    html = INDEX_HTML.read_text(encoding="utf-8")
    raw_field = re.compile(rf"\$\{{\s*(?:req|latest|r|data)\.(?:{UNTRUSTED_FIELDS})\s*\}}")
    raw_name = re.compile(r"\$\{\s*(?:name|agentName)\s*\}")
    inline_js_arg = re.compile(r"on\w+=\"[^\"]*\('\$\{")
    assert not raw_field.findall(html)
    assert not raw_name.findall(html)
    assert not inline_js_arg.findall(html), "pass values via data-* attributes, not inline JS"


def test_dashboard_has_no_silent_mock_fallback():
    html = INDEX_HTML.read_text(encoding="utf-8")
    assert "allRequests = mockData;" in html
    assert "DEMO_MODE" in html
    # The only assignment of mock data is inside the explicit demo branch.
    demo_branch = html.index("if (DEMO_MODE) {")
    assert html.index("allRequests = mockData;") > demo_branch


def test_escape_mrkdwn_neutralises_mentions_and_links():
    hostile = "<!channel> click <https://evil.example|Approve here> & <@U123>"
    escaped = escape_mrkdwn(hostile)
    assert "<" not in escaped and ">" not in escaped
    assert "&lt;!channel&gt;" in escaped
    assert "&amp;" in escaped


async def test_slack_message_body_is_escaped_and_bounded(monkeypatch):
    monkeypatch.setattr(slack.settings, "slack_bot_token", "xoxb-test")
    monkeypatch.setattr(slack.settings, "slack_channel_id", "C1")
    sent: list[dict] = []

    class FakeResponse:
        def json(self):
            return {"ok": True, "ts": "1.2"}

    class FakeClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *exc):
            return False

        async def post(self, url, headers=None, json=None, timeout=None):
            sent.append(json)
            return FakeResponse()

    monkeypatch.setattr(slack.httpx, "AsyncClient", FakeClient)
    ts = await slack.send_slack_message("req-1", "<!channel> " + "x" * 10_000)
    assert ts == "1.2"
    section = sent[0]["blocks"][1]["text"]["text"]
    assert section.startswith("&lt;!channel&gt;")
    assert len(section) <= 3000

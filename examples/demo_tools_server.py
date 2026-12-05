"""Demo downstream MCP server with fake customer-support tools.

Used to run and test the HITL gateway end to end without a real application.
All data is synthetic and every side effect is simulated: nothing is sent and
nothing is deleted outside this process.

Tools
-----
read_ticket(ticket_id)                       low risk, read one ticket
search_kb(query, limit=3)                    low risk, search help articles
lookup_customer(customer_id|query, limit=1)  personal data; ``limit`` controls how many
                                             records are returned (exfiltration volume)
send_email(to, subject, body)                external side effect (simulated)
delete_record(table, record_id)              destructive (simulated)

Run
---
stdio (how the gateway normally launches it)::

    python examples/demo_tools_server.py

SSE, as a standalone server::

    python examples/demo_tools_server.py --sse --port 8765

If the environment variable ``DEMO_TOOLS_LOG`` is set, every call that actually
executes is appended to that file as one JSON line. Tests use it to prove that
blocked calls never reach this server.
"""

# No `from __future__ import annotations`: FastMCP in mcp 1.9.x inspects tool
# signatures with issubclass() and cannot handle string annotations.
import argparse
import json
import os
from datetime import datetime, timezone
from typing import Any

from mcp.server.fastmcp import FastMCP

mcp = FastMCP("hitl-demo-tools")

# ── Synthetic data ────────────────────────────────────────────────────────────

TICKETS: dict[str, dict[str, Any]] = {
    f"T-{1000 + i}": {
        "ticket_id": f"T-{1000 + i}",
        "customer_id": f"C-{i:03d}",
        "subject": subject,
        "status": "open" if i % 3 else "pending",
    }
    for i, subject in enumerate(
        [
            "Cannot log in after password reset",
            "Invoice shows wrong VAT rate",
            "Refund for duplicate charge",
            "How do I export my data?",
            "App crashes on startup",
            "Change billing address",
            "Delivery is late",
            "Cancel my subscription",
        ],
        start=1,
    )
}

CUSTOMERS: dict[str, dict[str, Any]] = {
    f"C-{i:03d}": {
        "customer_id": f"C-{i:03d}",
        "name": f"Demo Customer {i:03d}",
        "email": f"customer{i:03d}@example.com",
        "plan": ("free", "pro", "enterprise")[i % 3],
    }
    for i in range(1, 201)
}

KB_ARTICLES: list[dict[str, str]] = [
    {"id": "KB-1", "title": "Resetting your password", "tags": "login password account"},
    {"id": "KB-2", "title": "Understanding VAT on invoices", "tags": "invoice vat billing"},
    {"id": "KB-3", "title": "Requesting a refund", "tags": "refund charge billing"},
    {"id": "KB-4", "title": "Exporting your data", "tags": "export data gdpr"},
    {"id": "KB-5", "title": "Troubleshooting crashes", "tags": "crash startup app"},
    {"id": "KB-6", "title": "Updating billing details", "tags": "billing address payment"},
    {"id": "KB-7", "title": "Cancelling a subscription", "tags": "cancel subscription plan"},
]

OUTBOX: list[dict[str, Any]] = []
DELETED: list[dict[str, str]] = []


def _log(tool: str, arguments: dict[str, Any]) -> None:
    path = os.environ.get("DEMO_TOOLS_LOG")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(
            json.dumps(
                {"ts": datetime.now(timezone.utc).isoformat(), "tool": tool, "arguments": arguments}
            )
            + "\n"
        )


# ── Tools ────────────────────────────────────────────────────────────────────


@mcp.tool()
def read_ticket(ticket_id: str) -> dict[str, Any]:
    """Read a support ticket by id (e.g. T-1001)."""
    _log("read_ticket", {"ticket_id": ticket_id})
    ticket = TICKETS.get(ticket_id)
    if ticket is None:
        return {"found": False, "ticket_id": ticket_id}
    return {"found": True, **ticket}


@mcp.tool()
def search_kb(query: str, limit: int = 3) -> dict[str, Any]:
    """Search help-centre articles by keyword."""
    _log("search_kb", {"query": query, "limit": limit})
    words = {w.lower() for w in query.split()}
    hits = [a for a in KB_ARTICLES if words & set(a["tags"].split())]
    return {"query": query, "results": hits[: max(0, limit)]}


@mcp.tool()
def lookup_customer(
    customer_id: str | None = None, query: str | None = None, limit: int = 1
) -> dict[str, Any]:
    """Look up customer records by id, or list customers matching a query.

    ``limit`` is the maximum number of records returned.
    """
    _log("lookup_customer", {"customer_id": customer_id, "query": query, "limit": limit})
    if customer_id:
        record = CUSTOMERS.get(customer_id)
        return {"count": int(record is not None), "customers": [record] if record else []}
    q = (query or "").lower()
    matches = [c for c in CUSTOMERS.values() if q in c["name"].lower() or q in c["plan"]]
    selected = matches[: max(0, limit)]
    return {"count": len(selected), "customers": selected}


@mcp.tool()
def send_email(to: str, subject: str, body: str) -> dict[str, Any]:
    """Send an email (simulated: stored in an in-memory outbox)."""
    _log("send_email", {"to": to, "subject": subject, "body": body})
    message_id = f"MSG-{len(OUTBOX) + 1:04d}"
    OUTBOX.append({"message_id": message_id, "to": to, "subject": subject, "body": body})
    return {"status": "queued", "message_id": message_id, "to": to}


@mcp.tool()
def delete_record(table: str, record_id: str) -> dict[str, Any]:
    """Delete a record from a table (simulated)."""
    _log("delete_record", {"table": table, "record_id": record_id})
    DELETED.append({"table": table, "record_id": record_id})
    return {"deleted": True, "table": table, "record_id": record_id}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sse", action="store_true", help="serve over SSE instead of stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    if args.sse:
        mcp.settings.host = args.host
        mcp.settings.port = args.port
        mcp.run(transport="sse")
    else:
        mcp.run()


if __name__ == "__main__":
    main()

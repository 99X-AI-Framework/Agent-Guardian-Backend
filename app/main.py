"""HTTP entry point for the Agent Guardian backend.

The database is opened read-only. Set ``AGENT_GUARDIAN_DB`` to override the
default database path.
"""

import json
import os
import sqlite3
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse


ROOT_DIR = Path(__file__).resolve().parent.parent
DATABASE_PATH = Path(
    os.environ.get("AGENT_GUARDIAN_DB", ROOT_DIR / "data" / "agent_guardian.db")
)


def get_read_only_connection() -> sqlite3.Connection:
    """Open the configured SQLite database without write access."""

    database_uri = "file:{}?mode=ro".format(DATABASE_PATH.resolve().as_posix())
    return sqlite3.connect(database_uri, uri=True)


def get_runs() -> list[dict[str, Any]]:
    """Return stored runs when the database contains a ``runs`` table."""

    with get_read_only_connection() as connection:
        table_exists = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'runs'"
        ).fetchone()
        if table_exists is None:
            return []

        connection.row_factory = sqlite3.Row
        rows = connection.execute("SELECT * FROM runs ORDER BY rowid DESC").fetchall()
        return [dict(row) for row in rows]


class RequestHandler(BaseHTTPRequestHandler):
    """Serve the backend's API endpoints."""

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/runs":
            self._send_json(get_runs())
        elif path == "/api/stream":
            self._send_sse({"type": "connected"})
        else:
            self.send_error(HTTPStatus.NOT_FOUND, "Route not found")

    def _send_json(self, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_sse(self, payload: dict[str, Any]) -> None:
        body = "data: {}\n\n".format(json.dumps(payload)).encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        """Keep the default access logging behavior."""

        super().log_message(format, *args)


def main() -> None:
    """Start the development HTTP server."""

    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8000"))), RequestHandler)
    print("Agent Guardian backend listening on http://localhost:{}".format(server.server_port))
    server.serve_forever()


if __name__ == "__main__":
    main()

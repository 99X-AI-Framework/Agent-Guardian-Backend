# Agent-Guardian-Backend

Read-only local Node.js (≥ 22 LTS) + Express Backend API for the Agent Guardian Operator Console.

## Setup & Run

```bash
npm install
npm start
```

Run automated tests:

```bash
npm test
```

## Configuration

| Environment Variable | Default | Description |
| --- | --- | --- |
| `GUARDIAN_DB_PATH` | `~/.agent-guardian/guardian.db` | Local SQLite WAL database opened strictly read-only |
| `API_PORT` | `8765` | Loopback port on `127.0.0.1` |
| `UI_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Strict CORS allowlist (never `*`) |

## Endpoints

- `GET /api/health` — returns `{ ok: true, db: boolean }`.
- `GET /api/runs` — returns runs ordered by `started_at DESC` with computed `status` (`"active"` / `"ended"`) and `healthy` (`true` / `false` / `null`).
- `GET /api/stream?run_id=...&backfill=200` — Server-Sent Events stream with `id: <row_id>`, `Last-Event-ID` / `?after=` resume, boolean `is_transport_detail`, parsed `detection_flags`, and `id: 0` + `event: reset` recovery on DB wipes/restores.

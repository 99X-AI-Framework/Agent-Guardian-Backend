# Agent-Guardian-Backend

## Run

```powershell
python -m app.main
```

The backend exposes:

- `GET /api/runs` for read-only access to the SQLite `runs` table.
- `GET /api/stream` as an SSE connection endpoint.

Set `AGENT_GUARDIAN_DB` to point at an existing SQLite database. The default
path is `data/agent_guardian.db`.
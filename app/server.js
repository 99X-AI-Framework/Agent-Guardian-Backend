"use strict";

const cors = require("cors");
const Database = require("better-sqlite3");
const express = require("express");
const os = require("node:os");
const path = require("node:path");

function expandHome(input) {
  if (input === "~") return os.homedir();
  if (input.startsWith("~/") || input.startsWith("~\\")) {
    return path.join(os.homedir(), input.slice(2));
  }
  return input;
}

const resolvedDbPath = path.resolve(
  expandHome(process.env.GUARDIAN_DB_PATH || "~/.agent-guardian/guardian.db"),
);
const apiPort = Number.parseInt(process.env.API_PORT || "8765", 10);
const allowedOrigins = (process.env.UI_ORIGINS || "http://localhost:3000,http://127.0.0.1:3000")
  .split(",")
  .map((origin) => origin.trim())
  .filter(Boolean)
  .filter((origin) => origin !== "*");

let db = null;

function tryOpenDb() {
  if (db) return true;
  try {
    db = new Database(resolvedDbPath, { readonly: true, fileMustExist: true });
    console.error(`Opened read-only Guardian database: ${resolvedDbPath}`);
    return true;
  } catch {
    // The Supervisor may not have created the database yet. Never create it here.
    return false;
  }
}

function closeDb() {
  if (db) db.close();
  db = null;
}

function runsWithHealth() {
  if (!db) return [];
  let rows;
  try {
    rows = db
      .prepare(
        "SELECT run_id, started_at, ended_at, last_heartbeat_at, dropped_count FROM runs ORDER BY started_at DESC",
      )
      .all();
  } catch (error) {
    if (String(error && error.message).includes("no such table")) {
      return [];
    }
    throw error;
  }
  const now = Date.now();
  return rows.map((row) => {
    const ended = row.ended_at !== null;
    const heartbeat = row.last_heartbeat_at ? Date.parse(row.last_heartbeat_at) : Number.NaN;
    const healthy = ended ? null : (Number.isFinite(heartbeat) && now - heartbeat < 15_000);
    return { ...row, status: ended ? "ended" : "active", healthy };
  });
}

function eventForApi(row) {
  let flags = [];
  try {
    flags = JSON.parse(row.detection_flags);
  } catch {
    flags = [];
  }
  return { ...row, is_transport_detail: Boolean(row.is_transport_detail), detection_flags: flags };
}

function writeSse(response, event, id = undefined) {
  if (id !== undefined) response.write(`id: ${id}\n`);
  if (event.type) response.write(`event: ${event.type}\n`);
  response.write(`data: ${JSON.stringify(event.data)}\n\n`);
}

function parseCursor(value) {
  const candidate = Array.isArray(value) ? value[0] : value;
  if (candidate === undefined || candidate === null || candidate === "") return null;
  const cursor = Number.parseInt(candidate, 10);
  return Number.isSafeInteger(cursor) && cursor > 0 ? cursor : null;
}

function createApp() {
  const app = express();
  app.use(cors({ origin: allowedOrigins, methods: ["GET"] }));

  app.get("/api/health", (_request, response) => {
    response.json({ ok: true, db: Boolean(db) });
  });

  app.get("/api/runs", (_request, response, next) => {
    try {
      response.json(runsWithHealth());
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/stream", (request, response) => {
    if (!db) {
      response.status(503).json({ error: "Database not ready" });
      return;
    }
    const runId = typeof request.query.run_id === "string" && request.query.run_id ? request.query.run_id : null;
    const requestedBackfill = Number.parseInt(request.query.backfill, 10);
    const backfill = Number.isSafeInteger(requestedBackfill) ? Math.max(0, Math.min(requestedBackfill, 10_000)) : 200;
    const suppliedCursor = parseCursor(request.headers["last-event-id"] ?? request.query.after);
    let cursor = suppliedCursor || 0;
    let cursorMsgId = null;
    let closed = false;

    response.set({ "Content-Type": "text/event-stream", "Cache-Control": "no-cache", Connection: "keep-alive" });
    response.flushHeaders();

    const sendRow = (row) => {
      const event = eventForApi(row);
      writeSse(response, { data: event }, event.row_id);
      cursor = event.row_id;
      cursorMsgId = event.message_id;
    };
    const emitReset = () => {
      writeSse(response, { type: "reset", data: {} }, 0);
      cursor = 0;
      cursorMsgId = null;
    };
    const checkReset = () => {
      if (cursor <= 0) return false;
      try {
        const row = db.prepare("SELECT message_id FROM events WHERE row_id = ?").get(cursor);
        if (!row || (cursorMsgId && row.message_id !== cursorMsgId)) {
          emitReset();
          return true;
        }
        if (!cursorMsgId) {
          cursorMsgId = row.message_id;
        }
      } catch {
        emitReset();
        return true;
      }
      return false;
    };
    const queryNew = () => {
      const sql = runId
        ? "SELECT * FROM events WHERE row_id > ? AND run_id = ? ORDER BY row_id ASC"
        : "SELECT * FROM events WHERE row_id > ? ORDER BY row_id ASC";
      return db.prepare(sql).all(...(runId ? [cursor, runId] : [cursor]));
    };
    const queryBackfill = () => {
      const sql = runId
        ? "SELECT * FROM (SELECT * FROM events WHERE run_id = ? ORDER BY row_id DESC LIMIT ?) ORDER BY row_id ASC"
        : "SELECT * FROM (SELECT * FROM events ORDER BY row_id DESC LIMIT ?) ORDER BY row_id ASC";
      return db.prepare(sql).all(...(runId ? [runId, backfill] : [backfill]));
    };

    // A cursor must name the same record to be trusted; otherwise tell EventSource to reset.
    const reset = checkReset();
    try {
      if (!suppliedCursor || reset) queryBackfill().forEach(sendRow);
      else queryNew().forEach(sendRow);
    } catch {
      emitReset();
    }

    const pollTimer = setInterval(() => {
      if (closed || !db) return;
      try {
        const didReset = checkReset();
        if (didReset) queryBackfill().forEach(sendRow);
        else queryNew().forEach(sendRow);
      } catch {
        // A transient database replacement is handled by reset on the next poll.
      }
    }, 1000);
    const keepaliveTimer = setInterval(() => {
      if (!closed) response.write(": keepalive\n\n");
    }, 15_000);
    request.on("close", () => {
      closed = true;
      clearInterval(pollTimer);
      clearInterval(keepaliveTimer);
    });
  });

  return app;
}

function start() {
  console.error(`Agent Guardian backend database path: ${resolvedDbPath}`);
  tryOpenDb();
  const retryTimer = setInterval(tryOpenDb, 1000);
  retryTimer.unref();
  const server = createApp().listen(apiPort, "127.0.0.1", () => {
    console.error(`Agent Guardian backend listening on http://127.0.0.1:${apiPort}`);
  });

  const shutdown = () => {
    clearInterval(retryTimer);
    server.close(() => {
      closeDb();
      process.exit(0);
    });
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);

  return server;
}

if (require.main === module) start();

module.exports = { closeDb, createApp, eventForApi, expandHome, runsWithHealth, start, tryOpenDb, resolvedDbPath };

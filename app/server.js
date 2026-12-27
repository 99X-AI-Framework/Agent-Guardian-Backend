"use strict";

const cors = require("cors");
const crypto = require("node:crypto");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const Database = require("better-sqlite3");
const express = require("express");

const MAX_FRAME_BYTES = 1_048_576;
const CONTROL_TIMEOUT_MS = 5_000;
const STALE_HEARTBEAT_MS = 15_000;
const VALID_ACTIONS = Object.freeze(["approve", "reject", "fallback", "resume", "terminate", "abort"]);
const VALID_ACTION_SET = new Set(VALID_ACTIONS);
const ALLOWED_ACTION_KEYS = new Set(["action", "reason", "model", "directive_id"]);
const SAFE_RUN_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/;

function expandHome(input) {
  if (input === "~") return os.homedir();
  if (input.startsWith("~/") || input.startsWith("~\\")) {
    return path.join(os.homedir(), input.slice(2));
  }
  return input;
}

function parseOrigins(raw) {
  return (raw || "http://localhost:3000,http://127.0.0.1:3000")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean)
    .filter((origin) => origin !== "*");
}

function parseControlPort(raw) {
  if (raw === undefined || raw === null || raw === "") return null;
  const text = String(raw).trim();
  if (!/^\d+$/.test(text)) return null;
  const port = Number.parseInt(text, 10);
  return Number.isSafeInteger(port) && port >= 1 && port <= 65_535 ? port : null;
}

function safeEqualString(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function extractRequestToken(request) {
  const authHeader = request.headers.authorization;
  if (typeof authHeader === "string" && authHeader.length > 7) {
    const scheme = authHeader.slice(0, 7);
    if (scheme.toLowerCase() === "bearer ") {
      const bearerToken = authHeader.slice(7).trim();
      if (bearerToken) return bearerToken;
    }
  }
  const headerToken = request.headers["x-guardian-token"];
  if (typeof headerToken === "string" && headerToken.trim()) {
    return headerToken.trim();
  }
  const queryToken = request.query && request.query.token;
  if (typeof queryToken === "string" && queryToken.trim()) {
    return queryToken.trim();
  }
  return null;
}

function resolveSessionToken(envToken = process.env.GUARDIAN_SESSION_TOKEN) {
  if (typeof envToken === "string" && envToken.trim()) {
    return { token: envToken.trim(), generated: false };
  }
  return { token: crypto.randomBytes(32).toString("base64url"), generated: true };
}

function generateCsrfToken() {
  return crypto.randomBytes(24).toString("base64url");
}

function encodeFrame(payload) {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  if (body.length === 0 || body.length > MAX_FRAME_BYTES) {
    throw new Error("IPC frame size out of bounds");
  }
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(body.length, 0);
  return Buffer.concat([header, body]);
}

function sendControlCommand(controlPort, payload, timeoutMs = CONTROL_TIMEOUT_MS) {
  return new Promise((resolve, reject) => {
    const port = parseControlPort(controlPort);
    if (port === null) {
      const err = new Error("Supervisor control channel unavailable");
      err.code = "SUPERVISOR_UNAVAILABLE";
      reject(err);
      return;
    }

    let frame;
    try {
      frame = encodeFrame(payload);
    } catch (err) {
      err.code = "INVALID_FRAME";
      reject(err);
      return;
    }

    const socket = net.createConnection({ host: "127.0.0.1", port });
    let settled = false;
    let buffer = Buffer.alloc(0);

    const fail = (message, code = "SUPERVISOR_UNAVAILABLE") => {
      if (settled) return;
      settled = true;
      socket.destroy();
      const err = new Error(message);
      err.code = code;
      reject(err);
    };

    const succeed = (data) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(data);
    };

    socket.setTimeout(timeoutMs);

    socket.once("connect", () => {
      socket.write(frame);
    });

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > MAX_FRAME_BYTES + 4) {
        fail("Supervisor response frame exceeds maximum size", "INVALID_RESPONSE");
        return;
      }
      if (buffer.length < 4) return;
      const expectedLength = buffer.readUInt32BE(0);
      if (expectedLength === 0 || expectedLength > MAX_FRAME_BYTES) {
        fail("Invalid Supervisor response frame length", "INVALID_RESPONSE");
        return;
      }
      if (buffer.length < 4 + expectedLength) return;
      const jsonBytes = buffer.subarray(4, 4 + expectedLength);
      try {
        succeed(JSON.parse(jsonBytes.toString("utf8")));
      } catch {
        fail("Invalid JSON in Supervisor response frame", "INVALID_RESPONSE");
      }
    });

    socket.once("timeout", () => {
      fail("Supervisor control channel timed out", "SUPERVISOR_UNAVAILABLE");
    });

    socket.once("error", () => {
      fail("Supervisor control channel unavailable", "SUPERVISOR_UNAVAILABLE");
    });

    socket.once("end", () => {
      if (!settled) {
        fail("Supervisor control channel closed without response", "SUPERVISOR_UNAVAILABLE");
      }
    });
  });
}

function validateActionBody(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return { error: "Request body must be a JSON object" };
  }
  const keys = Object.keys(body);
  for (const key of keys) {
    if (!ALLOWED_ACTION_KEYS.has(key)) {
      return { error: `Unknown field: ${key}` };
    }
  }
  if (typeof body.action !== "string" || !VALID_ACTION_SET.has(body.action)) {
    return { error: "Invalid action" };
  }
  const normalized = { action: body.action };
  if (body.reason !== undefined) {
    if (typeof body.reason !== "string" || body.reason.length > 1000) {
      return { error: "Invalid reason" };
    }
    normalized.reason = body.reason;
  }
  if (body.model !== undefined) {
    if (typeof body.model !== "string" || body.model.length === 0 || body.model.length > 200) {
      return { error: "Invalid model" };
    }
    normalized.model = body.model;
  }
  if (body.directive_id !== undefined) {
    if (typeof body.directive_id !== "string" || body.directive_id.length === 0 || body.directive_id.length > 128) {
      return { error: "Invalid directive_id" };
    }
    normalized.directive_id = body.directive_id;
  }
  return { value: normalized };
}

const resolvedDbPath = path.resolve(
  expandHome(process.env.GUARDIAN_DB_PATH || "~/.agent-guardian/guardian.db"),
);
const apiPort = Number.parseInt(process.env.PORT || process.env.API_PORT || "8765", 10);
const allowedOrigins = parseOrigins(process.env.UI_ORIGINS);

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

function readRecentLoopAlerts(runId) {
  if (!db) return [];
  let eventRows;
  try {
    eventRows = db
      .prepare(
        "SELECT row_id, step_id, tool_name, timestamp, detection_flags FROM events WHERE run_id = ? AND detection_flags LIKE '%EXACT_LOOP%' ORDER BY row_id DESC LIMIT 10",
      )
      .all(runId);
  } catch (error) {
    if (String(error && error.message).includes("no such table")) {
      return [];
    }
    return [];
  }
  const alerts = [];
  for (const row of eventRows) {
    let flags = [];
    try {
      flags = JSON.parse(row.detection_flags);
    } catch {
      flags = [];
    }
    if (Array.isArray(flags) && flags.includes("EXACT_LOOP")) {
      alerts.push({
        type: "EXACT_LOOP",
        severity: "warning",
        message: row.tool_name
          ? `Repeated loop detected on ${row.tool_name}`
          : "Repeated loop detected",
        tool_name: row.tool_name || null,
        step_id: row.step_id || null,
        row_id: row.row_id,
        timestamp: row.timestamp,
      });
    }
  }
  return alerts;
}

function enrichRunRow(row, now) {
  const ended = row.ended_at !== null;
  const heartbeat = row.last_heartbeat_at ? Date.parse(row.last_heartbeat_at) : Number.NaN;
  const healthy = ended ? null : (Number.isFinite(heartbeat) && now - heartbeat < STALE_HEARTBEAT_MS);
  const processHealth = healthy === true ? "RUNNING" : healthy === false ? "STALE" : "UNKNOWN";

  const recentAlerts = readRecentLoopAlerts(row.run_id);
  if (!ended && healthy === false) {
    recentAlerts.unshift({
      type: "STALE_HEARTBEAT",
      severity: "warning",
      message: "Worker heartbeat is missing or stale (>15s)",
      tool_name: null,
      step_id: null,
      row_id: null,
      timestamp: row.last_heartbeat_at || row.started_at,
    });
  }

  return {
    ...row,
    status: ended ? "ended" : "active",
    healthy,
    process_health: processHealth,
    cpu_percent: null,
    rss_mb: null,
    fsm_state: null,
    recovery_budget: null,
    recent_alerts: recentAlerts,
  };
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
  return rows.map((row) => enrichRunRow(row, now));
}

function runOverviewById(runId) {
  if (!db) return null;
  let row;
  try {
    row = db
      .prepare(
        "SELECT run_id, started_at, ended_at, last_heartbeat_at, dropped_count FROM runs WHERE run_id = ?",
      )
      .get(runId);
  } catch (error) {
    if (String(error && error.message).includes("no such table")) {
      return null;
    }
    throw error;
  }
  if (!row) return null;
  return enrichRunRow(row, Date.now());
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

function createApp(options = {}) {
  const sessionInfo = options.sessionToken
    ? { token: options.sessionToken, generated: false }
    : resolveSessionToken();
  const activeToken = sessionInfo.token;
  const csrfToken = options.csrfToken || generateCsrfToken();
  const origins = options.allowedOrigins ? parseOrigins(options.allowedOrigins.join(",")) : allowedOrigins;
  const originSet = new Set(origins);
  const getControlPort = () =>
    options.controlPort !== undefined ? options.controlPort : process.env.GUARDIAN_CONTROL_PORT;

  const app = express();
  app.disable("x-powered-by");
  app.use(
    cors({
      origin: origins,
      methods: ["GET", "POST", "OPTIONS"],
      allowedHeaders: ["Content-Type", "Authorization", "x-guardian-token", "x-csrf-token", "Last-Event-ID"],
    }),
  );
  app.use(express.json({ limit: "64kb", strict: true }));

  const requireAuth = (request, response, next) => {
    const candidate = extractRequestToken(request);
    if (!candidate || !safeEqualString(candidate, activeToken)) {
      response.status(401).json({ error: "Unauthorized" });
      return;
    }
    next();
  };

  const requireOriginAndCsrf = (request, response, next) => {
    const origin = request.headers.origin;
    if (typeof origin !== "string" || !originSet.has(origin)) {
      response.status(403).json({ error: "Forbidden: invalid origin" });
      return;
    }
    const providedCsrf = request.headers["x-csrf-token"];
    if (typeof providedCsrf !== "string" || !safeEqualString(providedCsrf, csrfToken)) {
      response.status(403).json({ error: "Forbidden: invalid CSRF token" });
      return;
    }
    next();
  };

  // Minimal unauthenticated liveness check (no run IDs, paths, or telemetry).
  app.get("/api/health", (_request, response) => {
    response.json({ status: "ok", ok: true, db: Boolean(db) });
  });

  // Protect all operator/telemetry/control endpoints with timing-safe token auth.
  app.get("/api/session", requireAuth, (_request, response) => {
    response.json({ csrfToken });
  });

  app.use("/api/runs", requireAuth);
  app.use("/api/stream", requireAuth);

  app.get("/api/runs", (_request, response, next) => {
    try {
      response.json(runsWithHealth());
    } catch (error) {
      next(error);
    }
  });

  app.get("/api/runs/:run_id/overview", (request, response, next) => {
    const runId = request.params.run_id;
    if (!SAFE_RUN_ID_RE.test(runId)) {
      response.status(400).json({ error: "Invalid run_id" });
      return;
    }
    try {
      const overview = runOverviewById(runId);
      if (!overview) {
        response.status(404).json({ error: "Run not found" });
        return;
      }
      response.json(overview);
    } catch (error) {
      next(error);
    }
  });

  // INTEGRATION (M1): mount read-only GET /api/runs/:run_id/compatibility route here.

  app.post("/api/runs/:run_id/actions", requireOriginAndCsrf, async (request, response) => {
    const runId = request.params.run_id;
    if (!SAFE_RUN_ID_RE.test(runId)) {
      response.status(400).json({ error: "Invalid run_id" });
      return;
    }
    const validation = validateActionBody(request.body);
    if (validation.error) {
      response.status(400).json({ error: validation.error });
      return;
    }
    const command = {
      run_id: runId,
      ...validation.value,
      requested_at: new Date().toISOString(),
    };
    try {
      const reply = await sendControlCommand(getControlPort(), command);
      response.status(200).json({
        ok: true,
        run_id: runId,
        action: validation.value.action,
        response: reply,
      });
    } catch (error) {
      if (error && error.code === "INVALID_RESPONSE") {
        response.status(502).json({ error: "Invalid response from Supervisor control channel", code: "INVALID_RESPONSE" });
        return;
      }
      response.status(503).json({
        error: "Supervisor control channel unavailable",
        code: "SUPERVISOR_UNAVAILABLE",
      });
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

  // Safe error handler: never leak stack traces, paths, or session tokens.
  app.use((error, _request, response, _next) => {
    if (error && error.type === "entity.too.large") {
      response.status(413).json({ error: "Payload too large" });
      return;
    }
    if (error && error.type === "entity.parse.failed") {
      response.status(400).json({ error: "Invalid JSON payload" });
      return;
    }
    response.status(500).json({ error: "Internal server error" });
  });

  return app;
}

function start() {
  const sessionInfo = resolveSessionToken();
  const csrfToken = generateCsrfToken();
  console.error(`Agent Guardian backend database path: ${resolvedDbPath}`);
  tryOpenDb();
  const retryTimer = setInterval(tryOpenDb, 1000);
  retryTimer.unref();
  const server = createApp({ sessionToken: sessionInfo.token, csrfToken }).listen(apiPort, "127.0.0.1", () => {
    const addr = server.address();
    const boundPort = addr && typeof addr === "object" ? addr.port : apiPort;
    console.error(`Agent Guardian backend listening on http://127.0.0.1:${boundPort}`);
    if (sessionInfo.generated) {
      console.log("Operator Console token ready (pass via Authorization: Bearer <token> or ?token=<token>)");
      console.log(`http://127.0.0.1:${boundPort}/?token=${sessionInfo.token}`);
    }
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

module.exports = {
  VALID_ACTIONS,
  closeDb,
  createApp,
  encodeFrame,
  eventForApi,
  expandHome,
  parseControlPort,
  resolvedDbPath,
  runsWithHealth,
  safeEqualString,
  sendControlCommand,
  start,
  tryOpenDb,
};

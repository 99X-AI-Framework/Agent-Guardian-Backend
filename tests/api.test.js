"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const Database = require("better-sqlite3");

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "guardian-api-"));
const dbPath = path.join(tempDir, "guardian.db");
const TEST_TOKEN = "test-session-token-m4-slice2";
process.env.GUARDIAN_DB_PATH = dbPath;
process.env.GUARDIAN_SESSION_TOKEN = TEST_TOKEN;
delete process.env.GUARDIAN_CONTROL_PORT;

const { closeDb, createApp, encodeFrame, tryOpenDb } = require("../app/server");

function authHeaders(extra = {}) {
  return { Authorization: `Bearer ${TEST_TOKEN}`, ...extra };
}

function seed() {
  const db = new Database(dbPath);
  db.pragma("journal_mode = WAL");
  db.exec(`
    CREATE TABLE IF NOT EXISTS runs (run_id TEXT PRIMARY KEY, started_at TEXT NOT NULL, ended_at TEXT, last_heartbeat_at TEXT, dropped_count INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS events (row_id INTEGER PRIMARY KEY AUTOINCREMENT, protocol_version TEXT NOT NULL, message_id TEXT NOT NULL UNIQUE, run_id TEXT NOT NULL, step_id TEXT NOT NULL, correlation_id TEXT NOT NULL, parent_correlation_id TEXT, seq INTEGER NOT NULL, event_type TEXT NOT NULL, timestamp TEXT NOT NULL, tool_name TEXT, provider TEXT NOT NULL, arguments_preview TEXT NOT NULL, arguments_hash TEXT, output_hash TEXT, status TEXT NOT NULL, duration_ms INTEGER NOT NULL, is_transport_detail INTEGER NOT NULL, detection_flags TEXT NOT NULL);
    DELETE FROM events; DELETE FROM runs;
  `);
  const now = new Date();
  const iso = (milliseconds) => new Date(now.getTime() + milliseconds).toISOString();
  db.prepare("INSERT INTO runs VALUES (?, ?, ?, ?, ?)").run("healthy", iso(-1000), null, iso(-1000), 0);
  db.prepare("INSERT INTO runs VALUES (?, ?, ?, ?, ?)").run("stale", iso(-30_000), null, iso(-30_000), 0);
  db.prepare("INSERT INTO runs VALUES (?, ?, ?, ?, ?)").run("ended", iso(-60_000), iso(-10_000), iso(-30_000), 0);
  insertEvent(db, "first-message", "healthy");
  db.close();
}

function insertEvent(db, messageId, runId = "healthy") {
  db.prepare(`INSERT INTO events(protocol_version,message_id,run_id,step_id,correlation_id,parent_correlation_id,seq,event_type,timestamp,tool_name,provider,arguments_preview,arguments_hash,output_hash,status,duration_ms,is_transport_detail,detection_flags)
    VALUES ('1.0', ?, ?, 'step-1', ?, NULL, 1, 'TOOL_EXECUTION', '2026-01-01T00:00:00Z', 'tool', 'test', '{}', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'SUCCESS', 1, 1, '["EXACT_LOOP"]')`).run(messageId, runId, `correlation-${messageId}`);
}

async function firstSseText(url, headers = {}) {
  const controller = new AbortController();
  const response = await fetch(url, { headers, signal: controller.signal });
  if (response.status !== 200) {
    const body = await response.text();
    return { status: response.status, text: body };
  }
  const reader = response.body.getReader();
  const { value } = await reader.read();
  controller.abort();
  return { status: response.status, text: new TextDecoder().decode(value) };
}

function startMockControlServer(replyPayload = { ok: true, accepted: true }) {
  return new Promise((resolve) => {
    const received = [];
    const mockServer = net.createServer((socket) => {
      let buf = Buffer.alloc(0);
      socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        if (buf.length < 4) return;
        const len = buf.readUInt32BE(0);
        if (buf.length < 4 + len) return;
        const message = JSON.parse(buf.subarray(4, 4 + len).toString("utf8"));
        received.push(message);
        socket.end(encodeFrame(replyPayload));
      });
    });
    mockServer.listen(0, "127.0.0.1", () => {
      resolve({
        port: mockServer.address().port,
        received,
        close: () => new Promise((done) => mockServer.close(() => done())),
      });
    });
  });
}

seed();
tryOpenDb();
let server;
let baseUrl;

test.before(async () => {
  server = createApp().listen(0, "127.0.0.1");
  await new Promise((resolve) => server.once("listening", resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

test.after(() => {
  server.close();
  closeDb();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

test("health returns minimal liveness without exposing telemetry or paths", async () => {
  const health = await fetch(`${baseUrl}/api/health`);
  assert.equal(health.status, 200);
  const body = await health.json();
  assert.deepEqual(body, { status: "ok", ok: true, db: true });
  assert.equal(JSON.stringify(body).includes(dbPath), false);
  assert.equal(JSON.stringify(body).includes("healthy"), false);
});

test("runs and stream reject missing or invalid token with 401 and allow valid token", async () => {
  const noAuthRuns = await fetch(`${baseUrl}/api/runs`);
  assert.equal(noAuthRuns.status, 401);
  const badAuthRuns = await fetch(`${baseUrl}/api/runs`, { headers: { Authorization: "Bearer wrong-token" } });
  assert.equal(badAuthRuns.status, 401);
  const badBodyText = await badAuthRuns.text();
  assert.equal(badBodyText.includes(TEST_TOKEN), false);

  const noAuthStream = await fetch(`${baseUrl}/api/stream`);
  assert.equal(noAuthStream.status, 401);
  const badAuthStream = await fetch(`${baseUrl}/api/stream?token=wrong-token`);
  assert.equal(badAuthStream.status, 401);

  const noAuthSession = await fetch(`${baseUrl}/api/session`);
  assert.equal(noAuthSession.status, 401);

  const runs = await fetch(`${baseUrl}/api/runs`, {
    headers: authHeaders({ Origin: "http://localhost:3000" }),
  });
  assert.equal(runs.status, 200);
  assert.equal(runs.headers.get("access-control-allow-origin"), "http://localhost:3000");
  const byId = Object.fromEntries((await runs.json()).map((run) => [run.run_id, run]));
  assert.equal(byId.healthy.healthy, true);
  assert.equal(byId.healthy.process_health, "RUNNING");
  assert.equal(byId.healthy.cpu_percent, null);
  assert.equal(byId.healthy.rss_mb, null);
  assert.equal(byId.healthy.fsm_state, null);
  assert.equal(byId.healthy.recovery_budget, null);
  assert.equal(byId.healthy.recent_alerts.some((a) => a.type === "EXACT_LOOP"), true);

  assert.equal(byId.stale.healthy, false);
  assert.equal(byId.stale.process_health, "STALE");
  assert.equal(byId.stale.recent_alerts.some((a) => a.type === "STALE_HEARTBEAT"), true);

  assert.equal(byId.ended.healthy, null);
  assert.equal(byId.ended.process_health, "UNKNOWN");

  const disallowed = await fetch(`${baseUrl}/api/runs`, {
    headers: authHeaders({ Origin: "http://evil.example" }),
  });
  assert.equal(disallowed.headers.get("access-control-allow-origin"), null);

  const viaHeader = await fetch(`${baseUrl}/api/runs`, { headers: { "x-guardian-token": TEST_TOKEN } });
  assert.equal(viaHeader.status, 200);

  const overview = await fetch(`${baseUrl}/api/runs/healthy/overview`, { headers: authHeaders() });
  assert.equal(overview.status, 200);
  assert.equal((await overview.json()).run_id, "healthy");

  const missingOverview = await fetch(`${baseUrl}/api/runs/does-not-exist/overview`, { headers: authHeaders() });
  assert.equal(missingOverview.status, 404);
});

test("session endpoint returns csrfToken when authorized", async () => {
  const res = await fetch(`${baseUrl}/api/session`, { headers: authHeaders() });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(typeof data.csrfToken, "string");
  assert.ok(data.csrfToken.length >= 20);
});

test("POST /api/runs/:run_id/actions enforces auth, origin, CSRF, schema, and returns 503 when control IPC is unavailable", async () => {
  const sessionRes = await fetch(`${baseUrl}/api/session`, { headers: authHeaders() });
  const { csrfToken } = await sessionRes.json();
  const dbSnapshotBefore = fs.readFileSync(dbPath);

  const noToken = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: "http://localhost:3000", "x-csrf-token": csrfToken },
    body: JSON.stringify({ action: "approve" }),
  });
  assert.equal(noToken.status, 401);

  const badOrigin = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": "application/json",
      Origin: "http://evil.example",
      "x-csrf-token": csrfToken,
    }),
    body: JSON.stringify({ action: "approve" }),
  });
  assert.equal(badOrigin.status, 403);

  const missingOrigin = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json", "x-csrf-token": csrfToken }),
    body: JSON.stringify({ action: "approve" }),
  });
  assert.equal(missingOrigin.status, 403);

  const missingCsrf = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json", Origin: "http://localhost:3000" }),
    body: JSON.stringify({ action: "approve" }),
  });
  assert.equal(missingCsrf.status, 403);

  const badCsrf = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": "application/json",
      Origin: "http://localhost:3000",
      "x-csrf-token": "wrong-csrf",
    }),
    body: JSON.stringify({ action: "approve" }),
  });
  assert.equal(badCsrf.status, 403);

  const invalidAction = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": "application/json",
      Origin: "http://localhost:3000",
      "x-csrf-token": csrfToken,
    }),
    body: JSON.stringify({ action: "exec_shell" }),
  });
  assert.equal(invalidAction.status, 400);

  const unknownField = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": "application/json",
      Origin: "http://localhost:3000",
      "x-csrf-token": csrfToken,
    }),
    body: JSON.stringify({ action: "approve", cmd: "rm -rf /" }),
  });
  assert.equal(unknownField.status, 400);

  const unavailable = await fetch(`${baseUrl}/api/runs/healthy/actions`, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": "application/json",
      Origin: "http://localhost:3000",
      "x-csrf-token": csrfToken,
    }),
    body: JSON.stringify({ action: "approve", reason: "operator verified" }),
  });
  assert.equal(unavailable.status, 503);
  assert.deepEqual(await unavailable.json(), {
    error: "Supervisor control channel unavailable",
    code: "SUPERVISOR_UNAVAILABLE",
  });

  // SQLite DB file stays untouched when control channel is unavailable.
  assert.equal(Buffer.compare(dbSnapshotBefore, fs.readFileSync(dbPath)), 0);
});

test("control IPC proxy forwards a length-prefixed JSON frame to loopback TCP server", async () => {
  const mock = await startMockControlServer({ ok: true, status: "accepted" });
  const controlApp = createApp({ controlPort: mock.port, sessionToken: TEST_TOKEN });
  const controlServer = controlApp.listen(0, "127.0.0.1");
  await new Promise((resolve) => controlServer.once("listening", resolve));
  const controlUrl = `http://127.0.0.1:${controlServer.address().port}`;
  try {
    const sessionRes = await fetch(`${controlUrl}/api/session`, { headers: authHeaders() });
    const { csrfToken } = await sessionRes.json();
    const res = await fetch(`${controlUrl}/api/runs/healthy/actions`, {
      method: "POST",
      headers: authHeaders({
        "Content-Type": "application/json",
        Origin: "http://127.0.0.1:3000",
        "x-csrf-token": csrfToken,
      }),
      body: JSON.stringify({
        action: "fallback",
        reason: "switch model",
        model: "gpt-4o-mini",
        directive_id: "dir-001",
      }),
    });
    assert.equal(res.status, 200);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.run_id, "healthy");
    assert.equal(data.action, "fallback");
    assert.deepEqual(data.response, { ok: true, status: "accepted" });
    assert.equal(mock.received.length, 1);
    assert.equal(mock.received[0].run_id, "healthy");
    assert.equal(mock.received[0].action, "fallback");
    assert.equal(mock.received[0].reason, "switch model");
    assert.equal(mock.received[0].model, "gpt-4o-mini");
    assert.equal(mock.received[0].directive_id, "dir-001");
    assert.equal(typeof mock.received[0].requested_at, "string");
  } finally {
    controlServer.close();
    await mock.close();
  }
});

test("SSE transforms booleans, filters by run_id, and honors Last-Event-ID and ?after=", async () => {
  const initial = await firstSseText(`${baseUrl}/api/stream?backfill=1&token=${TEST_TOKEN}`);
  assert.equal(initial.status, 200);
  assert.match(initial.text, /"is_transport_detail":true/);
  assert.match(initial.text, /"detection_flags":\["EXACT_LOOP"\]/);
  const writer = new Database(dbPath);
  insertEvent(writer, "second-message", "healthy");
  insertEvent(writer, "other-run-message", "stale");
  writer.close();
  const resumed = await firstSseText(`${baseUrl}/api/stream?run_id=healthy`, authHeaders({ "Last-Event-ID": "1" }));
  assert.match(resumed.text, /id: 2/);
  assert.match(resumed.text, /second-message/);
  assert.doesNotMatch(resumed.text, /other-run-message/);

  const viaAfter = await firstSseText(`${baseUrl}/api/stream?run_id=stale&after=2&token=${TEST_TOKEN}`);
  assert.match(viaAfter.text, /other-run-message/);
});

test("SSE emits reset after a database wipe or live transactional restore", async () => {
  const controller = new AbortController();
  const response = await fetch(`${baseUrl}/api/stream?backfill=1&token=${TEST_TOKEN}`, { signal: controller.signal });
  const reader = response.body.getReader();
  await reader.read(); // Backfill establishes both the row-id and message-id cursor.
  const writer = new Database(dbPath);
  writer.exec("DELETE FROM events;");
  insertEvent(writer, "restored-message", "healthy");
  writer.close();
  const { value } = await reader.read();
  controller.abort();
  assert.match(new TextDecoder().decode(value), /id: 0\nevent: reset\ndata: \{\}/);
});

test("null-DB safety when database is unavailable", async () => {
  closeDb();
  try {
    const health = await fetch(`${baseUrl}/api/health`);
    assert.deepEqual(await health.json(), { status: "ok", ok: true, db: false });
    const runs = await fetch(`${baseUrl}/api/runs`, { headers: authHeaders() });
    assert.deepEqual(await runs.json(), []);
    const stream = await fetch(`${baseUrl}/api/stream`, { headers: authHeaders() });
    assert.equal(stream.status, 503);
  } finally {
    tryOpenDb();
  }
});

"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const test = require("node:test");
const Database = require("better-sqlite3");

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "guardian-api-"));
const dbPath = path.join(tempDir, "guardian.db");
process.env.GUARDIAN_DB_PATH = dbPath;
const { closeDb, createApp, tryOpenDb } = require("../app/server");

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
  const reader = response.body.getReader();
  const { value } = await reader.read();
  controller.abort();
  return { status: response.status, text: new TextDecoder().decode(value) };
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

test("health, runs, and strict CORS", async () => {
  const health = await fetch(`${baseUrl}/api/health`);
  assert.deepEqual(await health.json(), { ok: true, db: true });
  const runs = await fetch(`${baseUrl}/api/runs`, { headers: { Origin: "http://localhost:3000" } });
  assert.equal(runs.headers.get("access-control-allow-origin"), "http://localhost:3000");
  const byId = Object.fromEntries((await runs.json()).map((run) => [run.run_id, run]));
  assert.equal(byId.healthy.healthy, true);
  assert.equal(byId.stale.healthy, false);
  assert.equal(byId.ended.healthy, null);
  const disallowed = await fetch(`${baseUrl}/api/runs`, { headers: { Origin: "http://evil.example" } });
  assert.equal(disallowed.headers.get("access-control-allow-origin"), null);
});

test("SSE transforms booleans, filters by run_id, and honors Last-Event-ID and ?after=", async () => {
  const initial = await firstSseText(`${baseUrl}/api/stream?backfill=1`);
  assert.equal(initial.status, 200);
  assert.match(initial.text, /"is_transport_detail":true/);
  assert.match(initial.text, /"detection_flags":\["EXACT_LOOP"\]/);
  const writer = new Database(dbPath);
  insertEvent(writer, "second-message", "healthy");
  insertEvent(writer, "other-run-message", "stale");
  writer.close();
  const resumed = await firstSseText(`${baseUrl}/api/stream?run_id=healthy`, { "Last-Event-ID": "1" });
  assert.match(resumed.text, /id: 2/);
  assert.match(resumed.text, /second-message/);
  assert.doesNotMatch(resumed.text, /other-run-message/);

  const viaAfter = await firstSseText(`${baseUrl}/api/stream?run_id=stale&after=2`);
  assert.match(viaAfter.text, /other-run-message/);
});

test("SSE emits reset after a database wipe or live transactional restore", async () => {
  const controller = new AbortController();
  const response = await fetch(`${baseUrl}/api/stream?backfill=1`, { signal: controller.signal });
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
    assert.deepEqual(await health.json(), { ok: true, db: false });
    const runs = await fetch(`${baseUrl}/api/runs`);
    assert.deepEqual(await runs.json(), []);
    const stream = await fetch(`${baseUrl}/api/stream`);
    assert.equal(stream.status, 503);
  } finally {
    tryOpenDb();
  }
});

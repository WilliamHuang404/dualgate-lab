#!/usr/bin/env node
/**
 * End-to-end smoke check. Starts the lab on an ephemeral loopback port,
 * exercises the real HTTP server/API/UI assets and exits non-zero on failure.
 * No files, network destinations, or credentials outside this machine are used.
 */
import assert from 'node:assert/strict';
import { startLabServer } from '../src/server.js';

const lab = await startLabServer({ port: 0, host: '127.0.0.1', scanOptions: { delayMs: 0 } });
const checks = [];

async function check(name, fn) {
  await fn();
  checks.push(name);
  console.log(`  PASS  ${name}`);
}

async function post(path, body) {
  const response = await fetch(`${lab.url}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const json = await response.json();
  return { response, json };
}

try {
  console.log(`DualGate Lab smoke check · ${lab.url}`);

  await check('health and static console', async () => {
    const health = await (await fetch(`${lab.url}/api/health`)).json();
    assert.equal(health.ok, true);
    const html = await (await fetch(`${lab.url}/`)).text();
    assert.match(html, /DUALGATE/);
    assert.equal((await fetch(`${lab.url}/app.js`)).status, 200);
    assert.equal((await fetch(`${lab.url}/styles.css`)).status, 200);
  });

  await check('SQLi vulnerable → vulnerable (error-based)', async () => {
    const { response, json } = await post('/api/sql/scan', { url: `${lab.url}/lab/sqli?id=1` });
    assert.equal(response.status, 200);
    assert.equal(json.verdict, 'vulnerable');
    assert.ok(json.findings.some((finding) => finding.technique === 'error-based'));
  });

  await check('SQLi hardened control → not_detected', async () => {
    const { response, json } = await post('/api/sql/scan', { url: `${lab.url}/lab/sqli-safe?id=1` });
    assert.equal(response.status, 200);
    assert.equal(json.verdict, 'not_detected');
    assert.equal(json.findings.length, 0);
  });

  await check('XSS vulnerable → vulnerable (reflected)', async () => {
    const { response, json } = await post('/api/xss/scan', { url: `${lab.url}/lab/xss?q=hello` });
    assert.equal(response.status, 200);
    assert.equal(json.verdict, 'vulnerable');
    assert.ok(json.findings.some((finding) => finding.technique === 'reflected'));
  });

  await check('XSS hardened control → not_detected', async () => {
    const { response, json } = await post('/api/xss/scan', { url: `${lab.url}/lab/xss-safe?q=hello` });
    assert.equal(response.status, 200);
    assert.equal(json.verdict, 'not_detected');
    assert.equal(json.findings.length, 0);
  });

  await check('DOM source→sink → heuristic hint only', async () => {
    const { response, json } = await post('/api/xss/scan', { url: `${lab.url}/lab/xss-dom` });
    assert.equal(response.status, 200);
    assert.equal(json.verdict, 'not_detected');
    assert.ok(json.domHints.length >= 1);
    assert.ok(json.domHints.every((hint) => hint.confidence === 'heuristic'));
  });

  await check('out-of-scope destination → rejected', async () => {
    const response = await fetch(`${lab.url}/api/sql/scan`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ url: 'https://example.com/?id=1' }),
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error.code, 'OUT_OF_SCOPE');
  });

  console.log(`\nSMOKE PASS · ${checks.length}/${checks.length} checks`);
} catch (error) {
  console.error(`\nSMOKE FAIL · ${error.stack || error.message}`);
  process.exitCode = 1;
} finally {
  await new Promise((resolve) => lab.server.close(() => resolve()));
}

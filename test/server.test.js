import test from 'node:test';
import assert from 'node:assert/strict';
import { startLabServer } from '../src/server.js';

async function withLab(run) {
  const lab = await startLabServer({ port: 0, host: '127.0.0.1', scanOptions: { delayMs: 0 } });
  try {
    await run(lab);
  } finally {
    await new Promise((resolve) => lab.server.close(() => resolve()));
  }
}

async function postJson(base, path, body, raw = JSON.stringify(body)) {
  const response = await fetch(`${base}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: raw,
  });
  const text = await response.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* static or malformed response */ }
  return { response, text, json };
}

test('server: health, static UI assets, security headers and 404 handling', async () => {
  await withLab(async ({ url }) => {
    const healthRes = await fetch(`${url}/api/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.name, 'dualgate-lab');
    assert.equal(health.version, '1.0.0');
    assert.equal(health.runtime, process.version);
    assert.equal(health.scope.loopbackOnly, true);
    assert.equal(health.labs.length, 5);

    const indexRes = await fetch(`${url}/`);
    assert.equal(indexRes.status, 200);
    const html = await indexRes.text();
    assert.match(html, /DualGate Lab/);
    assert.match(html, /id="sql-form"/);
    assert.match(html, /id="xss-form"/);
    const csp = indexRes.headers.get('content-security-policy');
    assert.match(csp, /default-src 'self'/);
    assert.match(csp, /script-src 'self'/);
    assert.doesNotMatch(csp, /unsafe-inline|unsafe-eval/);
    assert.equal(indexRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(indexRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(indexRes.headers.get('referrer-policy'), 'no-referrer');

    for (const [asset, type] of [['/styles.css', /text\/css/], ['/app.js', /javascript/], ['/favicon.svg', /image\/svg\+xml/]]) {
      const res = await fetch(`${url}${asset}`);
      assert.equal(res.status, 200, asset);
      assert.match(res.headers.get('content-type'), type, asset);
      assert.ok((await res.arrayBuffer()).byteLength > 100, asset);
    }
    const head = await fetch(`${url}/`, { method: 'HEAD' });
    assert.equal(head.status, 200);
    assert.equal((await head.arrayBuffer()).byteLength, 0);
    const icon = await fetch(`${url}/favicon.ico`);
    assert.equal(icon.status, 204);
    assert.equal((await fetch(`${url}/missing`)).status, 404);
    const apiMiss = await fetch(`${url}/api/missing`);
    assert.equal(apiMiss.status, 404);
    assert.equal((await apiMiss.json()).error.code, 'NOT_FOUND');
    assert.equal((await fetch(`${url}/api/health`, { method: 'POST' })).status, 405);
  });
});

test('server: SQL scan API confirms vulnerable lab and clears hardened control', async () => {
  await withLab(async ({ url }) => {
    const bad = await postJson(url, '/api/sql/scan', { url: `${url}/lab/sqli?id=1`, cookie: 'session=disposable-test-cookie' });
    assert.equal(bad.response.status, 200, bad.text);
    assert.equal(bad.json.kind, 'sqli');
    assert.equal(bad.json.verdict, 'vulnerable');
    assert.ok(bad.json.findings.length >= 1);
    assert.equal(bad.json.findings[0].parameter, 'id');
    assert.equal(bad.json.findings.some((finding) => finding.technique === 'error-based'), true);
    assert.equal(bad.text.includes('disposable-test-cookie'), false, 'cookie must not be persisted in report');
    assert.ok(bad.json.requestCount >= 2);

    const safe = await postJson(url, '/api/sql/scan', { url: `${url}/lab/sqli-safe?id=1` });
    assert.equal(safe.response.status, 200, safe.text);
    assert.equal(safe.json.verdict, 'not_detected');
    assert.equal(safe.json.findings.length, 0);
    assert.ok(safe.json.trace.length >= 8);
  });
});

test('server: XSS scan API confirms reflected lab, clears escaping control and labels DOM hints', async () => {
  await withLab(async ({ url }) => {
    const bad = await postJson(url, '/api/xss/scan', { url: `${url}/lab/xss?q=hello` });
    assert.equal(bad.response.status, 200, bad.text);
    assert.equal(bad.json.kind, 'xss');
    assert.equal(bad.json.verdict, 'vulnerable');
    assert.equal(bad.json.findings.length, 1);
    assert.equal(bad.json.findings[0].technique, 'reflected');
    assert.ok(bad.json.findings[0].variants.length >= 3);

    const safe = await postJson(url, '/api/xss/scan', { url: `${url}/lab/xss-safe?q=hello` });
    assert.equal(safe.response.status, 200, safe.text);
    assert.equal(safe.json.verdict, 'not_detected');
    assert.equal(safe.json.findings.length, 0);
    assert.equal(safe.json.observations[0].reflected, true);

    const dom = await postJson(url, '/api/xss/scan', { url: `${url}/lab/xss-dom` });
    assert.equal(dom.response.status, 200, dom.text);
    assert.equal(dom.json.verdict, 'not_detected');
    assert.equal(dom.json.findings.length, 0);
    assert.ok(dom.json.domHints.length >= 1);
    assert.equal(dom.json.domHints[0].source, 'location.hash');
    assert.equal(dom.json.domHints[0].sink, 'innerHTML');
    assert.equal(dom.json.domHints[0].confidence, 'heuristic');

    const domOff = await postJson(url, '/api/xss/scan', { url: `${url}/lab/xss-dom`, includeDom: false });
    assert.deepEqual(domOff.json.domHints, []);
  });
});

test('server: API validates JSON bodies, scope and cookie characters', async () => {
  await withLab(async ({ url }) => {
    const missing = await postJson(url, '/api/sql/scan', {});
    assert.equal(missing.response.status, 400);
    assert.equal(missing.json.error.code, 'INVALID_INPUT');
    assert.equal(typeof missing.json.error.message, 'string');

    const outside = await postJson(url, '/api/sql/scan', { url: 'https://example.com/?id=1' });
    assert.equal(outside.response.status, 400);
    assert.equal(outside.json.error.code, 'OUT_OF_SCOPE');
    assert.match(outside.json.error.message, /outside the lab scope/);

    const noParams = await postJson(url, '/api/sql/scan', { url: `${url}/lab` });
    assert.equal(noParams.response.status, 400);
    assert.equal(noParams.json.error.code, 'INVALID_INPUT');

    const badJson = await postJson(url, '/api/sql/scan', null, '{"url":');
    assert.equal(badJson.response.status, 400);
    assert.equal(badJson.json.error.code, 'INVALID_INPUT');

    const arrayBody = await postJson(url, '/api/sql/scan', [], '[]');
    assert.equal(arrayBody.response.status, 400);

    const textPlain = await fetch(`${url}/api/sql/scan`, { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{"url":"x"}' });
    assert.equal(textPlain.status, 400);
    assert.equal((await textPlain.json()).error.code, 'INVALID_INPUT');

    const oversized = await postJson(url, '/api/sql/scan', null, JSON.stringify({ url: 'http://127.0.0.1/', pad: 'x'.repeat(17000) }));
    assert.equal(oversized.response.status, 400);
    assert.match(oversized.json.error.message, /16 KiB/);

    const badCookie = await postJson(url, '/api/xss/scan', { url: `${url}/lab/xss?q=hello`, cookie: 'session=test\r\nX-Injected: 1' });
    assert.equal(badCookie.response.status, 400);
    assert.equal(badCookie.json.error.code, 'INVALID_INPUT');
    assert.match(badCookie.json.error.message, /Cookie/);
  });
});

test('server: demo routes are intentionally vulnerable only where labelled', async () => {
  await withLab(async ({ url }) => {
    const index = await fetch(`${url}/lab`);
    assert.equal(index.status, 200);
    assert.match(await index.text(), /练习靶场/);

    const injected = await fetch(`${url}/lab/sqli?id=${encodeURIComponent("1'")}`);
    assert.equal(injected.status, 500);
    assert.match(await injected.text(), /Demo SQL error:/);
    const safeInjected = await fetch(`${url}/lab/sqli-safe?id=${encodeURIComponent("1'")}`);
    assert.equal(safeInjected.status, 200);
    assert.match(await safeInjected.text(), /No account found/);

    const script = '<img src=x onerror=alert(1)>';
    const reflected = await fetch(`${url}/lab/xss?q=${encodeURIComponent(script)}`);
    assert.equal(reflected.status, 200);
    assert.match(await reflected.text(), /onerror=alert\(1\)/);
    const escaped = await fetch(`${url}/lab/xss-safe?q=${encodeURIComponent(script)}`);
    assert.equal(escaped.status, 200);
    const escapedHtml = await escaped.text();
    assert.match(escapedHtml, /&lt;img src=x onerror=alert\(1\)&gt;/);
    assert.equal(escapedHtml.includes(`<div class="result">${script}</div>`), false);

    const dom = await fetch(`${url}/lab/xss-dom`);
    assert.equal(dom.status, 200);
    const domHtml = await dom.text();
    assert.match(domHtml, /output\.innerHTML = fragment/);
    assert.equal((await fetch(`${url}/lab/unknown`)).status, 404);
    assert.equal((await fetch(`${url}/lab/sqli`, { method: 'POST' })).status, 405);
  });
});

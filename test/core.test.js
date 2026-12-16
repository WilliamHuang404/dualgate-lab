import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { assertInScope, ScopeError, isLoopbackHost, isPrivateLabHost, describeScope } from '../src/core/scope.js';
import { SafeHttpClient } from '../src/core/http.js';
import { scanSql } from '../src/core/scan-sql.js';
import { scanXss, findDomHints, xssProbes } from '../src/core/scan-xss.js';

function listen(handler) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, url: `http://127.0.0.1:${server.address().port}` });
    });
  });
}

function close(server) {
  return new Promise((resolve) => server.close(() => resolve()));
}

test('scope: loopback and private address classification', () => {
  for (const host of ['localhost', 'app.localhost', '127.0.0.1', '127.8.9.10', '[::1]']) {
    assert.equal(isLoopbackHost(host), true, host);
  }
  for (const host of ['10.0.0.1', '172.16.0.1', '192.168.1.1', 'example.com', '127.example.com']) {
    assert.equal(isLoopbackHost(host), false, host);
  }
  assert.equal(isPrivateLabHost('10.1.2.3'), true);
  assert.equal(isPrivateLabHost('172.31.1.1'), true);
  assert.equal(isPrivateLabHost('172.32.1.1'), false);
  assert.equal(isPrivateLabHost('192.168.0.5'), true);
  assert.equal(isPrivateLabHost('fd12::1'), true);
  assert.equal(isPrivateLabHost('8.8.8.8'), false);
});

test('scope: loopback is default, private is explicit, metadata and public are rejected', () => {
  assert.equal(assertInScope('http://127.0.0.1:5000/lab/sqli?id=1').href, 'http://127.0.0.1:5000/lab/sqli?id=1');
  assert.equal(assertInScope('http://[::1]:5000/').hostname, '[::1]');
  for (const target of [
    'http://example.com/?id=1',
    'http://10.0.0.8/?id=1',
    'http://169.254.169.254/latest/meta-data/',
    'http://[fe80::1]/',
    'http://user:pass@127.0.0.1/',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'not a url',
  ]) {
    assert.throws(() => assertInScope(target), (error) => error instanceof ScopeError && error.code === 'OUT_OF_SCOPE', target);
  }
  assert.equal(assertInScope('http://10.0.0.8/?id=1', { allowPrivate: true }).hostname, '10.0.0.8');
  assert.equal(assertInScope('http://192.168.1.7/', { allowPrivate: true }).hostname, '192.168.1.7');
  assert.equal(assertInScope('http://[fd00::2]/', { allowPrivate: true }).hostname, '[fd00::2]');
  for (const blocked of ['http://169.254.169.254/', 'http://[fe80::1]/', 'http://metadata.google.internal/', 'http://example.org/']) {
    assert.throws(() => assertInScope(blocked, { allowPrivate: true }), ScopeError, blocked);
  }
  for (const metadata of ['http://169.254.169.254/latest/meta-data/', 'http://metadata.google.internal/computeMetadata/v1/']) {
    assert.throws(() => assertInScope(metadata, { allowPrivate: true, allowedOrigins: [new URL(metadata).origin] }), ScopeError);
  }
  assert.equal(assertInScope('https://app.example.test:8443/lab', { allowedOrigins: ['https://app.example.test:8443'] }).origin, 'https://app.example.test:8443');
  assert.throws(() => assertInScope('https://app.example.test:9999/lab', { allowedOrigins: ['https://app.example.test:8443'] }), ScopeError);
  assert.deepEqual(describeScope({ allowedOrigins: ['http://127.0.0.1:5000'] }), { loopbackOnly: true, allowPrivate: false, allowedOrigins: ['http://127.0.0.1:5000'] });
});

test('http client: only GET, optional test cookie, bounded scope and redirect handling', async () => {
  const seen = [];
  const { server, url } = await listen((req, res) => {
    seen.push({ method: req.method, cookie: req.headers.cookie, url: req.url });
    if (req.url === '/start') { res.writeHead(302, { location: '/final' }); res.end(); return; }
    if (req.url === '/final') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('arrived'); return; }
    if (req.url === '/public') { res.writeHead(302, { location: 'https://example.com/' }); res.end(); return; }
    if (req.url === '/big') { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('x'.repeat(3000)); return; }
    if (req.url === '/slow') { setTimeout(() => { if (!res.writableEnded) res.end('late'); }, 500); return; }
    res.writeHead(200); res.end('echo');
  });
  try {
    const client = new SafeHttpClient({ delayMs: 0, maxRequests: 4, maxBytes: 1024, timeoutMs: 200 });
    const echo = await client.get(`${url}/echo`, { cookie: 'session=test' });
    assert.equal(echo.text, 'echo');
    assert.equal(echo.status, 200);
    assert.deepEqual(seen[0], { method: 'GET', cookie: 'session=test', url: '/echo' });

    const moved = await client.get(`${url}/start`);
    assert.equal(moved.text, 'arrived');
    assert.equal(moved.redirects, 1);

    await assert.rejects(client.get(`${url}/echo`, { cookie: 'bad\r\nX-Test: 1' }), (error) => error.code === 'INVALID_INPUT' && error.httpStatus === 400);

    await assert.rejects(client.get(`${url}/public`), (error) => error instanceof ScopeError && /Redirect blocked/.test(error.message));
    assert.equal(seen.some((request) => request.url.startsWith('//example')), false);

    // requestCount is 4 after echo + start + final + public(302); the next request is refused locally.
    await assert.rejects(client.get(`${url}/echo`), (error) => error.code === 'BUDGET_EXHAUSTED' && error.httpStatus === 429);

    const bigClient = new SafeHttpClient({ delayMs: 0, maxBytes: 1024 });
    await assert.rejects(bigClient.get(`${url}/big`), (error) => error.code === 'RESPONSE_TOO_LARGE');
    const slowClient = new SafeHttpClient({ delayMs: 0, timeoutMs: 200 });
    await assert.rejects(slowClient.get(`${url}/slow`), (error) => error.code === 'TIMEOUT' && error.httpStatus === 504);
  } finally {
    await close(server);
  }
});

test('sql scanner: error-based signal on a new database error only', async () => {
  const { server, url } = await listen((req, res) => {
    const id = new URL(req.url, 'http://127.0.0.1').searchParams.get('id') ?? '';
    if (id.includes("'")) { res.writeHead(500); res.end('sqlite error near "\'": syntax error'); return; }
    res.end('Account: alice');
  });
  try {
    const report = await scanSql(`${url}/item?id=1`, { delayMs: 0 });
    assert.equal(report.kind, 'sqli');
    assert.equal(report.verdict, 'vulnerable');
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].technique, 'error-based');
    assert.equal(report.findings[0].parameter, 'id');
    assert.match(report.findings[0].payload, /'$/);
    assert.equal(report.trace.length, report.requestCount);
    assert.ok(report.requestCount <= 120);

    const quiet = await listen((req, res) => res.end('Tutorial: SQLite error handling is useful'));
    try {
      const safe = await scanSql(`${quiet.url}/item?id=1`, { delayMs: 0 });
      assert.equal(safe.verdict, 'not_detected');
      assert.equal(safe.findings.length, 0);
    } finally { await close(quiet.server); }
  } finally { await close(server); }
});

test('sql scanner: boolean-based signal requires TRUE matching baseline and FALSE differing', async () => {
  const { server, url } = await listen((req, res) => {
    const id = new URL(req.url, 'http://127.0.0.1').searchParams.get('id') ?? '';
    const falsy = id.includes('AND 1=2') || id.includes("'1'='2'") || id.includes('"1"="2"');
    res.end(falsy ? 'No row' : 'Account: alice | Role: analyst');
  });
  try {
    const report = await scanSql(`${url}/item?id=1`, { delayMs: 0 });
    assert.equal(report.verdict, 'vulnerable');
    assert.equal(report.findings[0].technique, 'boolean-based');
    assert.equal(report.findings[0].evidence.truthyMatchesBaseline, true);
    assert.notEqual(report.findings[0].evidence.truthyBytes, report.findings[0].evidence.falsyBytes);
  } finally { await close(server); }
});

test('sql scanner: validation and out-of-scope targets fail before any request', async () => {
  let hits = 0;
  const { server, url } = await listen((req, res) => { hits += 1; res.end('ok'); });
  try {
    await assert.rejects(scanSql(`${url}/item`, { delayMs: 0 }), (error) => error.code === 'INVALID_INPUT' && error.httpStatus === 400);
    await assert.rejects(scanSql(`${url}/item?id=1`, { delayMs: 0, params: ['missing'] }), (error) => error.code === 'INVALID_INPUT');
    await assert.rejects(scanSql('http://example.com/?id=1'), ScopeError);
    assert.equal(hits, 0);
  } finally { await close(server); }
});

test('xss scanner: inert reflection probes confirm raw contexts and do not follow scripts', async () => {
  let hits = 0;
  const { server, url } = await listen((req, res) => {
    hits += 1;
    const q = new URL(req.url, 'http://127.0.0.1').searchParams.get('q') ?? '';
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<html><body><div>${q}</div></body></html>`);
  });
  try {
    const report = await scanXss(`${url}/search?q=hello`, { delayMs: 0 });
    assert.equal(report.kind, 'xss');
    assert.equal(report.verdict, 'vulnerable');
    assert.equal(report.findings.length, 1);
    assert.equal(report.findings[0].parameter, 'q');
    assert.equal(report.findings[0].technique, 'reflected');
    assert.ok(report.findings[0].variants.length >= 3);
    assert.ok(report.trace.every((item) => item.url.startsWith(url)));
    assert.equal(hits, report.requestCount);
    assert.equal(report.verdict === 'vulnerable' && report.findings.some((finding) => finding.domHints), false);
  } finally { await close(server); }
});

test('xss scanner: escaped reflections are not confirmed as reflected XSS', async () => {
  const { server, url } = await listen((req, res) => {
    const q = new URL(req.url, 'http://127.0.0.1').searchParams.get('q') ?? '';
    const escaped = q.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
    res.end(`<html><body><div>${escaped}</div></body></html>`);
  });
  try {
    const report = await scanXss(`${url}/search?q=hello`, { delayMs: 0 });
    assert.equal(report.verdict, 'not_detected');
    assert.equal(report.findings.length, 0);
    assert.equal(report.observations[0].reflected, true);
    assert.equal(report.observations[0].rawExecutableMarkup, false);
    assert.ok(report.notes.some((note) => note.includes('encoded or altered')));
  } finally { await close(server); }
});

test('xss scanner: DOM source-to-sink hints are heuristic and excluded from confirmed findings', async () => {
  const page = `<html><script>const fragment = decodeURIComponent(location.hash.slice(1));
    const output = document.querySelector('#out'); output.innerHTML = fragment;</script></html>`;
  const hints = findDomHints(page);
  assert.equal(hints.length, 1);
  assert.equal(hints[0].source, 'location.hash');
  assert.equal(hints[0].sink, 'innerHTML');
  assert.equal(hints[0].confidence, 'heuristic');
  assert.equal(findDomHints('<script src="/app.js"></script>').length, 0);
  assert.ok(xssProbes('dgx1').every((probe) => probe.payload.includes('dgx1')));

  const { server, url } = await listen((req, res) => res.end(page));
  try {
    const report = await scanXss(`${url}/dom`, { delayMs: 0 });
    assert.equal(report.requestCount, 1);
    assert.equal(report.verdict, 'not_detected');
    assert.equal(report.findings.length, 0);
    assert.equal(report.domHints.length, 1);
    const withoutDom = await scanXss(`${url}/dom`, { delayMs: 0, includeDom: false });
    assert.deepEqual(withoutDom.domHints, []);
  } finally { await close(server); }
});

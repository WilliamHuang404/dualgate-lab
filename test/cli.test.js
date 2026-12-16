import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { startLabServer } from '../src/server.js';

const ROOT = path.resolve(fileURLToPath(new URL('..', import.meta.url)));

function runCli(args) {
  return new Promise((resolve, reject) => {
    const env = { ...process.env };
    delete env.DUALGATE_ALLOW_PRIVATE;
    const child = spawn(process.execPath, ['src/cli.js', ...args], { cwd: ROOT, env, windowsHide: true });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
    child.once('error', reject);
    child.once('close', (code, signal) => resolve({ code, signal, stdout, stderr }));
  });
}

test('cli: help, version and argument errors', async () => {
  const version = await runCli(['--version']);
  assert.equal(version.code, 0);
  assert.match(version.stdout, /DualGate Lab 1\.0\.0/);

  const help = await runCli(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /Usage:/);
  assert.match(help.stdout, /Exit codes/);

  const unknown = await runCli(['scan-sql', 'http://127.0.0.1:1/', '--definitely-not-a-flag']);
  assert.equal(unknown.code, 2);
  assert.match(unknown.stderr, /Unknown option/);

  const outside = await runCli(['scan-sql', 'https://example.com/?id=1', '--json']);
  assert.equal(outside.code, 2);
  assert.match(outside.stderr, /OUT_OF_SCOPE/);
});

test('cli: JSON reports and exit codes for vulnerable and safe controls', async () => {
  const lab = await startLabServer({ port: 0, scanOptions: { delayMs: 0 } });
  try {
    const badSql = await runCli(['scan-sql', `${lab.url}/lab/sqli?id=1`, '--json', '--delay', '0']);
    assert.equal(badSql.code, 1, badSql.stderr);
    const sqlReport = JSON.parse(badSql.stdout);
    assert.equal(sqlReport.kind, 'sqli');
    assert.equal(sqlReport.verdict, 'vulnerable');
    assert.ok(sqlReport.findings.length >= 1);

    const safeSql = await runCli(['scan-sql', `${lab.url}/lab/sqli-safe?id=1`, '--json', '--delay', '0']);
    assert.equal(safeSql.code, 0, safeSql.stderr);
    assert.equal(JSON.parse(safeSql.stdout).verdict, 'not_detected');

    const badXss = await runCli(['scan-xss', `${lab.url}/lab/xss?q=hello`, '--json', '--delay', '0']);
    assert.equal(badXss.code, 1, badXss.stderr);
    const xssReport = JSON.parse(badXss.stdout);
    assert.equal(xssReport.kind, 'xss');
    assert.equal(xssReport.verdict, 'vulnerable');

    const safeXss = await runCli(['scan-xss', `${lab.url}/lab/xss-safe?q=hello`, '--json', '--delay', '0']);
    assert.equal(safeXss.code, 0, safeXss.stderr);
    assert.equal(JSON.parse(safeXss.stdout).verdict, 'not_detected');

    const dom = await runCli(['scan-xss', `${lab.url}/lab/xss-dom`, '--delay', '0']);
    assert.equal(dom.code, 0, dom.stderr);
    assert.match(dom.stdout, /VULNERABLE \(reflected\)|NO REFLECTED SIGNAL DETECTED/);
    assert.match(dom.stdout, /DOM hint\s*: location\.hash -> innerHTML/);
  } finally {
    await new Promise((resolve) => lab.server.close(() => resolve()));
  }
});

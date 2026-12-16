#!/usr/bin/env node
import { scanSql } from './core/scan-sql.js';
import { scanXss } from './core/scan-xss.js';
import { startLabServer } from './server.js';

const HELP = `DualGate Lab 1.0.0 — local SQLi / XSS practice scanner

Usage:
  dualgate serve [--port 5000] [--host 127.0.0.1] [--allow-private]
  dualgate scan-sql <url> [options]
  dualgate scan-xss <url> [options]
  dualgate --help | --version

Options:
  --json                 Print the full machine-readable report
  --cookie <value>       Single-line disposable lab session cookie
  --param <name>         Test only this query parameter (repeatable)
  --allow-private        Explicitly allow RFC 1918 / IPv6 ULA lab targets
  --allowed-origin <url> Explicit exact origin allowlist entry (repeatable)
  --timeout <ms>         Per-request timeout, 200..15000 (default 5000)
  --delay <ms>           Delay between requests, 0..5000 (default 70)

Scope:
  Loopback only by default. Link-local / cloud metadata addresses are always
  rejected. The /lab/* practice targets are intentionally insecure.

Exit codes for scans: 0 = completed, no signal; 1 = finding(s); 2 = usage or request error.
`;

function parseFlags(argv) {
  const flags = { _: [], json: false, allowPrivate: process.env.DUALGATE_ALLOW_PRIVATE === '1' };
  const valueFlags = new Set(['port', 'host', 'cookie', 'param', 'allowed-origin', 'timeout', 'delay']);
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token.startsWith('--')) { flags._.push(token); continue; }
    const key = token.slice(2);
    if (key === 'json') flags.json = true;
    else if (key === 'allow-private') flags.allowPrivate = true;
    else if (key === 'help') flags.help = true;
    else if (key === 'version') flags.version = true;
    else if (key === 'no-dom') flags.noDom = true;
    else if (valueFlags.has(key)) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith('--')) throw new Error(`--${key} needs a value`);
      i += 1;
      if (key === 'param' || key === 'allowed-origin') (flags[key] ??= []).push(value);
      else flags[key] = value;
    } else throw new Error(`Unknown option --${key}`);
  }
  return flags;
}

function scanOptions(flags) {
  const options = {
    allowPrivate: Boolean(flags.allowPrivate),
    allowedOrigins: flags['allowed-origin'] ?? [],
    cookie: flags.cookie ?? '',
    params: flags.param,
  };
  for (const key of ['timeout', 'delay']) {
    if (flags[key] !== undefined) {
      const value = Number(flags[key]);
      if (!Number.isFinite(value) || value < 0) throw new Error(`--${key} must be a non-negative number`);
      options[key === 'timeout' ? 'timeoutMs' : 'delayMs'] = value;
    }
  }
  return options;
}

function printSql(report) {
  console.log(`DualGate SQLi report`);
  console.log(`Target   : ${report.target}`);
  console.log(`Verdict  : ${report.verdict === 'vulnerable' ? 'VULNERABLE' : 'NO SIGNAL DETECTED'}`);
  console.log(`Requests : ${report.requestCount} | duration ${report.durationMs} ms`);
  for (const finding of report.findings) {
    console.log(`\n[${finding.id}] ${finding.title}`);
    console.log(`  parameter : ${finding.parameter}`);
    console.log(`  technique : ${finding.technique} | confidence ${finding.confidence}`);
    console.log(`  payload   : ${finding.payload}`);
    console.log(`  evidence  : ${finding.evidence.excerpt}`);
    console.log(`  fix       : ${finding.remediation}`);
  }
  for (const note of report.notes) console.log(`  note      : ${note}`);
}

function printXss(report) {
  console.log(`DualGate XSS report`);
  console.log(`Target   : ${report.target}`);
  console.log(`Verdict  : ${report.verdict === 'vulnerable' ? 'VULNERABLE (reflected)' : 'NO REFLECTED SIGNAL DETECTED'}`);
  console.log(`Requests : ${report.requestCount} | duration ${report.durationMs} ms`);
  for (const finding of report.findings) {
    console.log(`\n[${finding.id}] ${finding.title}`);
    console.log(`  parameter : ${finding.parameter}`);
    console.log(`  technique : ${finding.technique} | confidence ${finding.confidence}`);
    for (const variant of finding.variants) console.log(`  vector    : ${variant.variant} — ${variant.payload}`);
    console.log(`  evidence  : ${finding.evidence.excerpt}`);
    console.log(`  fix       : ${finding.remediation}`);
  }
  for (const hint of report.domHints) {
    console.log(`  DOM hint  : ${hint.source} -> ${hint.sink} (heuristic only) ${hint.excerpt}`);
  }
  for (const note of report.notes) console.log(`  note      : ${note}`);
}

async function main() {
  let flags;
  try {
    flags = parseFlags(process.argv.slice(2));
  } catch (error) {
    console.error(`Argument error: ${error.message}\nRun with --help for usage.`);
    process.exitCode = 2;
    return;
  }
  if (flags.version) { console.log('DualGate Lab 1.0.0'); return; }
  const command = flags._[0];
  if (flags.help || !command || command === 'help') { console.log(HELP); return; }

  try {
    if (command === 'serve') {
      const port = flags.port === undefined ? 5000 : Number(flags.port);
      if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('--port must be an integer from 0 to 65535');
      const host = flags.host ?? '127.0.0.1';
      const { server, url } = await startLabServer({ host, port, scanOptions: { ...scanOptions(flags), params: undefined, cookie: '' } });
      console.log(`DualGate Lab console : ${url}`);
      console.log(`Practice targets     : ${url}/lab`);
      console.log(`Scope                : ${flags.allowPrivate ? 'loopback + explicit private lab ranges' : 'loopback only'}`);
      console.log('Press Ctrl+C to stop.');
      const shutdown = () => server.close(() => process.exit(0));
      process.once('SIGINT', shutdown);
      process.once('SIGTERM', shutdown);
      return;
    }

    if (command === 'scan-sql' || command === 'scan-xss') {
      const target = flags._[1];
      if (!target) throw new Error(`Usage: dualgate ${command} <url>`);
      const options = scanOptions(flags);
      const report = command === 'scan-sql'
        ? await scanSql(target, options)
        : await scanXss(target, { ...options, includeDom: !flags.noDom });
      if (flags.json) console.log(JSON.stringify(report, null, 2));
      else if (command === 'scan-sql') printSql(report);
      else printXss(report);
      process.exitCode = report.findings.length ? 1 : 0;
      return;
    }

    throw new Error(`Unknown command "${command}". Run with --help for usage.`);
  } catch (error) {
    console.error(`Error${error.code ? ` [${error.code}]` : ''}: ${error.message}`);
    process.exitCode = 2;
  }
}

await main();

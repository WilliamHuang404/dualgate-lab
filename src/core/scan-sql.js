import { createHash, randomBytes } from 'node:crypto';
import { assertInScope } from './scope.js';
import { InputError, SafeHttpClient } from './http.js';

const REMEDIATION = 'Use parameterized queries / prepared statements with bound values. Never concatenate request data into SQL, and return generic errors without database details.';

// Signatures are compared against the baseline: a technology name in the
// normal page (for example a tutorial mentioning SQLite) is not a finding.
const SQL_ERROR_SIGNATURES = [
  /SQLSTATE\[[A-Z0-9]{5}\]/,
  /you have an error in your sql syntax/i,
  /SQLite error[: ]|SQLite3?::|SQLite\/JDBC/i,
  /near "[^"]{1,120}": syntax error/i,
  /unrecognized token:/i,
  /no such (?:column|table|function):/i,
  /quoted string not properly terminated/i,
  /unclosed quotation mark after the character string/i,
  /ORA-\d{5}/,
  /PG::[A-Za-z]+:.*ERROR:/i,
  /invalid input syntax for type/i,
  /mysql_(?:fetch|query|num_rows)/i,
  /Warning:\s*my?sqli?_/i,
  /Incorrect syntax near/i,
  /conversion failed when converting/i,
];

const ERROR_PROBES = [
  (value) => `${value}'`,
  (value) => `${value}"`,
  (value) => `${value})`,
];

function normalize(text) {
  return String(text).replace(/\s+/g, ' ').trim();
}

function signature(response) {
  return createHash('sha256').update(normalize(response.text)).digest('hex');
}

function sameResponse(a, b) {
  return a.status === b.status && signature(a) === signature(b);
}

function withParam(base, name, value) {
  const next = new URL(base.href);
  next.searchParams.set(name, value);
  return next;
}

function excerptAround(text, index, length = 120) {
  const clean = normalize(text);
  if (!clean) return '(empty response body)';
  const start = Math.max(0, index - 32);
  return `${start > 0 ? '…' : ''}${clean.slice(start, start + length)}${start + length < clean.length ? '…' : ''}`;
}

function findSqlError(response, baseline) {
  for (const pattern of SQL_ERROR_SIGNATURES) {
    const hit = pattern.exec(response.text);
    if (!hit) continue;
    if (pattern.test(baseline.text)) continue;
    return { signature: hit[0], excerpt: excerptAround(response.text, hit.index) };
  }
  return null;
}

function booleanPairs(original) {
  const pairs = [];
  const numeric = /^-?\d+$/.test(original);
  if (numeric) {
    pairs.push({
      style: 'numeric',
      truthy: `${original} AND 1=1`,
      falsy: `${original} AND 1=2`,
    });
  }
  pairs.push({
    style: 'single-quoted',
    truthy: `${original}' AND '1'='1'-- `,
    falsy: `${original}' AND '1'='2'-- `,
  });
  pairs.push({
    style: 'double-quoted',
    truthy: `${original}" AND "1"="1"-- `,
    falsy: `${original}" AND "1"="2"-- `,
  });
  return pairs;
}

/**
 * Detect error-based and boolean-based SQL injection signals on query
 * parameters. Detection only: this function never extracts database contents.
 */
export async function scanSql(target, options = {}) {
  const startedAt = new Date().toISOString();
  const started = Date.now();
  const client = options.client ?? new SafeHttpClient(options);
  const base = assertInScope(target, client.scope);
  const names = [...new Set(base.searchParams.keys())];
  const selected = Array.isArray(options.params) && options.params.length
    ? names.filter((name) => options.params.includes(name))
    : names.slice(0, 8);

  if (!names.length) throw new InputError('Target URL needs at least one query parameter (for example ?id=1).');
  if (!selected.length) throw new InputError('None of the requested parameters exist in the target URL.');

  const trace = [];
  const findings = [];
  const notes = [];
  const cookie = options.cookie ?? '';
  let nonce = randomBytes(3).toString('hex');

  const visit = async (url, label) => {
    const response = await client.get(url, { cookie });
    trace.push({
      label,
      url: url.href,
      status: response.status,
      durationMs: response.durationMs,
      bytes: response.bytes,
    });
    return response;
  };

  for (const name of selected) {
    const original = base.searchParams.get(name) ?? '';
    const baseline = await visit(base, `SQL baseline · ${name}`);
    let reported = false;

    for (const makeProbe of ERROR_PROBES) {
      const payload = makeProbe(original);
      const response = await visit(withParam(base, name, payload), `SQL error probe · ${name}`);
      const error = findSqlError(response, baseline);
      if (!error) continue;
      findings.push({
        id: `SQLI-${String(findings.length + 1).padStart(2, '0')}`,
        category: 'sqli',
        parameter: name,
        technique: 'error-based',
        title: 'Database error appears only after a quote probe',
        confidence: 'high',
        payload,
        evidence: {
          baselineStatus: baseline.status,
          probeStatus: response.status,
          signature: error.signature,
          excerpt: error.excerpt,
        },
        remediation: REMEDIATION,
      });
      reported = true;
      break;
    }
    if (reported) continue;

    for (const pair of booleanPairs(original)) {
      const truthy = await visit(withParam(base, name, pair.truthy), `SQL boolean TRUE · ${name}`);
      const falsy = await visit(withParam(base, name, pair.falsy), `SQL boolean FALSE · ${name}`);
      if (sameResponse(baseline, truthy) && !sameResponse(truthy, falsy)) {
        const index = normalize(falsy.text).length ? 0 : 0;
        findings.push({
          id: `SQLI-${String(findings.length + 1).padStart(2, '0')}`,
          category: 'sqli',
          parameter: name,
          technique: 'boolean-based',
          title: `TRUE/FALSE conditions change the ${pair.style} response`,
          confidence: 'high',
          payload: pair.falsy,
          evidence: {
            baselineStatus: baseline.status,
            truthyStatus: truthy.status,
            falsyStatus: falsy.status,
            truthyMatchesBaseline: true,
            truthyBytes: truthy.bytes,
            falsyBytes: falsy.bytes,
            excerpt: excerptAround(falsy.text, index),
          },
          remediation: REMEDIATION,
        });
        reported = true;
        break;
      }
    }
    if (!reported) notes.push(`No SQL injection signal detected for "${name}" with error or boolean probes.`);
  }

  return {
    kind: 'sqli',
    version: 1,
    scanId: `${Date.now().toString(36)}-${nonce}`,
    target: base.href,
    startedAt,
    durationMs: Date.now() - started,
    requestCount: client.requestCount,
    techniques: ['error-based', 'boolean-based'],
    verdict: findings.length ? 'vulnerable' : 'not_detected',
    findings,
    notes,
    trace,
  };
}

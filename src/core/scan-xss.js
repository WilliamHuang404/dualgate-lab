import { randomBytes } from 'node:crypto';
import { assertInScope } from './scope.js';
import { SafeHttpClient } from './http.js';

const REMEDIATION = 'Escape output for the exact HTML context (element body, attribute, URL, or script) and prefer framework auto-escaping. For DOM sinks use textContent and a strict Trusted Types / CSP policy. Validate and sanitize rich HTML with an allowlist library on the server.';

function normalize(text) {
  return String(text).replace(/\s+/g, ' ').trim();
}

function withParam(base, name, value) {
  const next = new URL(base.href);
  next.searchParams.set(name, value);
  return next;
}

function excerptAround(text, needle, length = 150) {
  const index = text.indexOf(needle);
  const clean = normalize(text);
  if (index < 0) return clean.slice(0, length);
  // Whitespace normalization can shift the index slightly; locate the first
  // meaningful prefix of the probe in the clean excerpt instead.
  const anchor = normalize(needle).slice(0, 24);
  const at = clean.indexOf(anchor);
  if (at < 0) return clean.slice(0, length);
  const start = Math.max(0, at - 36);
  return `${start > 0 ? '…' : ''}${clean.slice(start, start + length)}${start + length < clean.length ? '…' : ''}`;
}

/**
 * Heuristic static hints for DOM-based XSS. Findings are low-confidence review
 * prompts, not confirmed vulnerabilities: the scanner does not execute a browser.
 */
export function findDomHints(html) {
  const hints = [];
  const scriptPattern = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let script;
  while ((script = scriptPattern.exec(html)) && hints.length < 8) {
    if (/\bsrc\s*=/i.test(script[1])) continue; // inline script bodies only
    const code = script[2];
    const sources = [
      ['location.hash', /\blocation\.hash\b/],
      ['location.search', /\blocation\.search\b/],
      ['document.URL', /\bdocument\.(?:URL|documentURI)\b/],
      ['document.referrer', /\bdocument\.referrer\b/],
      ['window.name', /\bwindow\.name\b/],
      ['postMessage', /\b(?:addEventListener\s*\(\s*['"]message['"]|onmessage\b)/],
      ['URLSearchParams', /\bURLSearchParams\b/],
    ];
    const sinks = [
      ['innerHTML', /\b[\w$.]+\.innerHTML\s*(?:\+?=)/],
      ['outerHTML', /\b[\w$.]+\.outerHTML\s*(?:\+?=)/],
      ['insertAdjacentHTML', /\binsertAdjacentHTML\s*\(/],
      ['document.write', /\bdocument\.write(?:ln)?\s*\(/],
      ['eval', /\beval\s*\(/],
      ['setTimeout(string)', /\bsetTimeout\s*\(\s*[^,)]*(?:location|search|hash|input|data)/],
    ];
    for (const [sourceName, sourcePattern] of sources) {
      if (!sourcePattern.test(code)) continue;
      for (const [sinkName, sinkPattern] of sinks) {
        const hit = sinkPattern.exec(code);
        if (!hit) continue;
        const start = Math.max(0, hit.index - 48);
        hints.push({
          kind: 'dom-review-hint',
          source: sourceName,
          sink: sinkName,
          confidence: 'heuristic',
          excerpt: normalize(code.slice(start, start + 170)),
          note: 'Static source-to-sink pattern only; confirm manually in an isolated browser lab.',
        });
      }
    }
  }
  return hints;
}

export function xssProbes(marker) {
  return [
    {
      variant: 'HTML element injection',
      payload: `<img src=x onerror=alert('${marker}')>`,
      context: 'HTML body',
    },
    {
      variant: 'Attribute breakout',
      payload: `" autofocus onfocus=alert('${marker}') data-dgx="${marker}`,
      context: 'Quoted attribute',
    },
    {
      variant: 'SVG element injection',
      payload: `<svg onload=alert('${marker}')>`,
      context: 'HTML body',
    },
    {
      variant: 'Script context breakout',
      payload: `</script><script>alert('${marker}')</script>`,
      context: 'Inline script',
    },
  ];
}

/**
 * Reflected XSS detection using inert, uniquely marked probes. The scanner
 * inspects raw response text; it never opens a browser or executes a payload.
 */
export async function scanXss(target, options = {}) {
  const startedAt = new Date().toISOString();
  const started = Date.now();
  const client = options.client ?? new SafeHttpClient(options);
  const base = assertInScope(target, client.scope);
  const names = [...new Set(base.searchParams.keys())];
  const selected = Array.isArray(options.params) && options.params.length
    ? names.filter((name) => options.params.includes(name))
    : names.slice(0, 8);
  const cookie = options.cookie ?? '';
  const nonce = randomBytes(4).toString('hex');
  const trace = [];
  const findings = [];
  const observations = [];
  const notes = [];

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

  const baseline = await visit(base, 'XSS baseline');
  const domHints = options.includeDom === false ? [] : findDomHints(baseline.text);
  if (!selected.length) {
    notes.push(names.length
      ? 'Requested parameters were not present in the target URL.'
      : 'No query parameters to test for reflected XSS. DOM hints, when present, are heuristic only.');
  }

  for (const name of selected) {
    const marker = `dgx${nonce}${findings.length}${name.replace(/[^a-z0-9]/gi, '').slice(0, 6)}`;
    const canary = `${marker}canary`;
    const reflected = await visit(withParam(base, name, canary), `XSS reflection canary · ${name}`);
    if (!reflected.text.includes(canary)) {
      observations.push({ parameter: name, reflected: false, rawExecutableMarkup: false });
      notes.push(`Canary for "${name}" was not reflected in the response.`);
      continue;
    }

    const variants = [];
    let firstEvidence = null;
    for (const probe of xssProbes(marker)) {
      const response = await visit(withParam(base, name, probe.payload), `XSS probe · ${name} · ${probe.variant}`);
      if (!response.text.includes(probe.payload)) continue;
      const evidence = {
        status: response.status,
        bytes: response.bytes,
        excerpt: excerptAround(response.text, probe.payload),
      };
      variants.push({ ...probe, evidence });
      if (!firstEvidence) firstEvidence = evidence;
    }

    if (variants.length) {
      findings.push({
        id: `XSS-${String(findings.length + 1).padStart(2, '0')}`,
        category: 'xss',
        parameter: name,
        technique: 'reflected',
        title: `${variants.length} unescaped executable context${variants.length > 1 ? 's' : ''} confirmed by response reflection`,
        confidence: 'high',
        payload: variants[0].payload,
        variants,
        evidence: firstEvidence,
        remediation: REMEDIATION,
      });
      observations.push({ parameter: name, reflected: true, rawExecutableMarkup: true });
    } else {
      observations.push({ parameter: name, reflected: true, rawExecutableMarkup: false });
      notes.push(`"${name}" was reflected, but tested event/script payloads appeared only encoded or altered.`);
    }
  }

  if (domHints.length) {
    notes.push(`${domHints.length} DOM source-to-sink pattern${domHints.length > 1 ? 's' : ''} found. These are review hints, not confirmed execution.`);
  }

  return {
    kind: 'xss',
    version: 1,
    scanId: `${Date.now().toString(36)}-${nonce}`,
    target: base.href,
    startedAt,
    durationMs: Date.now() - started,
    requestCount: client.requestCount,
    techniques: ['reflected', 'dom-static-hints'],
    verdict: findings.length ? 'vulnerable' : 'not_detected',
    findings,
    observations,
    domHints,
    notes,
    trace,
  };
}

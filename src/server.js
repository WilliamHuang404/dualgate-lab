import http from 'node:http';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanSql } from './core/scan-sql.js';
import { scanXss } from './core/scan-xss.js';
import { describeScope } from './core/scope.js';
import { InputError } from './core/http.js';
import { handleDemo } from './demo.js';

const PUBLIC_DIR = fileURLToPath(new URL('../public/', import.meta.url));
const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/styles.css': ['styles.css', 'text/css; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/favicon.svg': ['favicon.svg', 'image/svg+xml'],
};
const MAX_BODY_BYTES = 16 * 1024;

const UI_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'";

function writeJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  });
  res.end(body);
}

async function readJsonBody(req) {
  const type = String(req.headers['content-type'] ?? '').toLowerCase();
  if (!type.startsWith('application/json')) {
    throw new InputError('Requests must use Content-Type: application/json.');
  }
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) throw new InputError('Request body exceeds the 16 KiB limit.');
    chunks.push(chunk);
  }
  if (!size) throw new InputError('Request body is empty.');
  let body;
  try {
    body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  } catch {
    throw new InputError('Request body is not valid JSON.');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new InputError('Request body must be a JSON object.');
  }
  return body;
}

function errorPayload(error) {
  if (error?.httpStatus) {
    return { status: error.httpStatus, payload: { error: { code: error.code ?? 'REQUEST_ERROR', message: error.message } } };
  }
  return { status: 500, payload: { error: { code: 'INTERNAL_ERROR', message: 'Unexpected server error. Check the local server log.' } } };
}

/**
 * @param {{scanOptions?: import('./core/http.js').SafeHttpClient extends never ? never : object}} [options]
 */
export function createLabServer(options = {}) {
  const scanOptions = { ...(options.scanOptions ?? {}) };

  return http.createServer(async (req, res) => {
    let url;
    try {
      url = new URL(req.url ?? '/', 'http://127.0.0.1');
    } catch {
      writeJson(res, 400, { error: { code: 'BAD_REQUEST', message: 'Malformed request URL.' } });
      return;
    }

    try {
      if (handleDemo(req, res, url)) return;

      if (url.pathname === '/favicon.ico') {
        res.writeHead(204);
        res.end();
        return;
      }

      if (req.method === 'GET' && url.pathname === '/api/health') {
        writeJson(res, 200, {
          ok: true,
          name: 'dualgate-lab',
          version: '1.0.0',
          runtime: process.version,
          scope: describeScope(scanOptions),
          labs: ['/lab/sqli?id=1', '/lab/sqli-safe?id=1', '/lab/xss?q=hello', '/lab/xss-safe?q=hello', '/lab/xss-dom'],
        });
        return;
      }

      if (req.method === 'POST' && (url.pathname === '/api/sql/scan' || url.pathname === '/api/xss/scan')) {
        const body = await readJsonBody(req);
        if (typeof body.url !== 'string' || !body.url.trim()) throw new InputError('Field "url" is required.');
        const params = Array.isArray(body.params) ? body.params.filter((p) => typeof p === 'string').slice(0, 16) : undefined;
        const cookie = typeof body.cookie === 'string' ? body.cookie.trim() : '';
        const common = { ...scanOptions, cookie, params };
        const report = url.pathname === '/api/sql/scan'
          ? await scanSql(body.url.trim(), common)
          : await scanXss(body.url.trim(), { ...common, includeDom: body.includeDom !== false });
        writeJson(res, 200, report);
        return;
      }

      if (STATIC_FILES[url.pathname] && (req.method === 'GET' || req.method === 'HEAD')) {
        const [filename, contentType] = STATIC_FILES[url.pathname];
        const file = await readFile(path.join(PUBLIC_DIR, filename));
        res.writeHead(200, {
          'content-type': contentType,
          'content-length': file.length,
          'cache-control': 'no-cache',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'x-frame-options': 'DENY',
          'content-security-policy': UI_CSP,
        });
        res.end(req.method === 'HEAD' ? undefined : file);
        return;
      }

      if (url.pathname.startsWith('/api/')) {
        const allowedMethod = url.pathname === '/api/health' ? 'GET'
          : (url.pathname === '/api/sql/scan' || url.pathname === '/api/xss/scan') ? 'POST'
            : null;
        const methodMismatch = allowedMethod !== null && req.method !== allowedMethod;
        if (allowedMethod !== null) res.setHeader('allow', allowedMethod);
        writeJson(res, methodMismatch ? 405 : 404, {
          error: {
            code: methodMismatch ? 'METHOD_NOT_ALLOWED' : 'NOT_FOUND',
            message: methodMismatch ? 'This API route does not support the request method.' : 'No such API route.',
          },
        });
        return;
      }
      writeJson(res, 404, { error: { code: 'NOT_FOUND', message: 'Not found.' } });
    } catch (error) {
      const { status, payload } = errorPayload(error);
      if (status >= 500 && !error?.httpStatus) console.error('[dualgate] request failed:', error);
      if (error instanceof InputError && error.message.includes('Request body exceeds')) {
        // Stop consuming an oversized request stream.
        req.resume();
      }
      if (!res.headersSent) writeJson(res, status, payload);
      else res.end();
    }
  });
}

export async function startLabServer(options = {}) {
  const host = options.host ?? '127.0.0.1';
  const port = Number.isInteger(options.port) ? options.port : 5000;
  const server = createLabServer(options);
  await new Promise((resolve, reject) => {
    const onError = (error) => { server.off('listening', onListening); reject(error); };
    const onListening = () => { server.off('error', onError); resolve(); };
    server.once('error', onError);
    server.once('listening', onListening);
    server.listen(port, host);
  });
  const actualPort = server.address().port;
  const displayHost = host.includes(':') ? `[${host}]` : host;
  return { server, host, port: actualPort, url: `http://${displayHost}:${actualPort}` };
}

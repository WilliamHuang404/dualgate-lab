import { assertInScope, ScopeError } from './scope.js';

export class HttpError extends Error {
  constructor(message, code = 'HTTP_ERROR', httpStatus = 502) {
    super(message);
    this.name = 'HttpError';
    this.code = code;
    this.httpStatus = httpStatus;
  }
}

export class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = 'InputError';
    this.code = 'INVALID_INPUT';
    this.httpStatus = 400;
  }
}

export const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function clamp(value, min, max) {
  const n = Number(value);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, Math.trunc(n))) : min;
}

/**
 * A deliberately small HTTP client for scanners. It only issues GET requests,
 * validates the initial URL and every redirect hop, and bounds time, response
 * size, request rate, and total request budget.
 */
export class SafeHttpClient {
  constructor(options = {}) {
    this.scope = {
      allowPrivate: Boolean(options.allowPrivate),
      allowedOrigins: options.allowedOrigins ?? [],
    };
    this.timeoutMs = clamp(options.timeoutMs ?? 5000, 200, 15000);
    this.maxBytes = clamp(options.maxBytes ?? 1_000_000, 1024, 5_000_000);
    this.maxRequests = clamp(options.maxRequests ?? 120, 1, 500);
    this.delayMs = clamp(options.delayMs ?? 70, 0, 5000);
    this.maxRedirects = 5;
    this.userAgent = options.userAgent ?? 'DualGate-Lab/1.0 (local security education)';
    this.requestCount = 0;
    this.lastRequestAt = 0;
  }

  async #throttle() {
    if (!this.lastRequestAt) return;
    const wait = this.delayMs - (Date.now() - this.lastRequestAt);
    if (wait > 0) await sleep(wait);
    this.lastRequestAt = Date.now();
  }

  /**
   * @param {string|URL} input
   * @param {{cookie?: string}} [options]
   * @returns {Promise<{status:number,text:string,url:string,durationMs:number,bytes:number,redirects:number}>}
   */
  async get(input, options = {}) {
    let current = assertInScope(input, this.scope);
    const cookie = options.cookie ?? '';
    if (typeof cookie !== 'string' || /[\r\n]/.test(cookie) || cookie.length > 8192) {
      throw new InputError('Cookie must be a single line no longer than 8192 characters.');
    }

    for (let redirects = 0; ; redirects += 1) {
      if (this.requestCount >= this.maxRequests) {
        throw new HttpError(`Request budget of ${this.maxRequests} exhausted.`, 'BUDGET_EXHAUSTED', 429);
      }
      await this.#throttle();
      this.requestCount += 1;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      const started = Date.now();
      let response;
      try {
        const headers = {
          accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.5',
          'user-agent': this.userAgent,
        };
        if (cookie) headers.cookie = cookie;
        response = await fetch(current, {
          method: 'GET',
          redirect: 'manual',
          headers,
          signal: controller.signal,
        });

        if (response.status >= 300 && response.status < 400 && response.status !== 304) {
          const location = response.headers.get('location');
          await response.body?.cancel().catch(() => {});
          if (!location) throw new HttpError('Redirect response did not include a Location header.', 'BAD_REDIRECT');
          if (redirects >= this.maxRedirects) {
            throw new HttpError(`Too many redirects (limit ${this.maxRedirects}).`, 'TOO_MANY_REDIRECTS');
          }
          const next = new URL(location, current);
          try {
            current = assertInScope(next, this.scope);
          } catch (error) {
            if (error instanceof ScopeError) throw new ScopeError(`Redirect blocked: ${error.message}`);
            throw error;
          }
          continue;
        }

        const declared = Number(response.headers.get('content-length') ?? 0);
        if (declared > this.maxBytes) {
          await response.body?.cancel().catch(() => {});
          throw new HttpError(`Response exceeds the ${this.maxBytes}-byte limit.`, 'RESPONSE_TOO_LARGE');
        }
        const buffer = Buffer.from(await response.arrayBuffer());
        if (buffer.length > this.maxBytes) {
          throw new HttpError(`Response exceeds the ${this.maxBytes}-byte limit.`, 'RESPONSE_TOO_LARGE');
        }
        return {
          status: response.status,
          text: buffer.toString('utf8'),
          url: current.href,
          durationMs: Date.now() - started,
          bytes: buffer.length,
          redirects,
        };
      } catch (error) {
        if (error instanceof ScopeError || error instanceof HttpError) throw error;
        if (controller.signal.aborted) {
          throw new HttpError(`Request timed out after ${this.timeoutMs} ms.`, 'TIMEOUT', 504);
        }
        const cause = error?.cause?.code ? ` (${error.cause.code})` : '';
        throw new HttpError(`Target could not be reached${cause}.`, 'UNREACHABLE');
      } finally {
        clearTimeout(timer);
      }
    }
  }
}

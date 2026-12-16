import net from 'node:net';

/** Error raised when a destination is outside the configured lab scope. */
export class ScopeError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScopeError';
    this.code = 'OUT_OF_SCOPE';
    this.httpStatus = 400;
  }
}

function bareHost(hostname) {
  return hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

/** True only for names that mean this machine, without performing DNS I/O. */
export function isLoopbackHost(hostname) {
  const host = bareHost(hostname);
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (net.isIPv4(host)) return host.startsWith('127.');
  return net.isIPv6(host) && host === '::1';
}

/** RFC 1918 IPv4 ranges plus IPv6 unique-local addresses. */
export function isPrivateLabHost(hostname) {
  const host = bareHost(hostname);
  if (net.isIPv4(host)) {
    const [a, b] = host.split('.').map(Number);
    return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168);
  }
  if (net.isIPv6(host)) return /^f[cd][0-9a-f]{2}:/i.test(host) || host === '::1';
  return false;
}

function isLinkLocalOrMetadata(hostname) {
  const host = bareHost(hostname);
  if (net.isIPv4(host)) {
    const [a, b] = host.split('.').map(Number);
    return a === 169 && b === 254 || a === 0;
  }
  if (net.isIPv6(host)) return /^fe[89ab][0-9a-f]?/i.test(host) || host === '::';
  return host.endsWith('.metadata') || host.endsWith('.internal');
}

/**
 * Validate a URL against the lab destination policy.
 * Default: literal loopback only. Opt-in private mode adds RFC 1918 / ULA but
 * never link-local metadata addresses. Explicit origins are exact matches.
 */
export function assertInScope(input, options = {}) {
  const { allowPrivate = false, allowedOrigins = [] } = options;
  let url;
  try {
    url = input instanceof URL ? new URL(input.href) : new URL(String(input));
  } catch {
    throw new ScopeError('Target must be a valid absolute URL.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ScopeError('Only http:// and https:// targets are supported.');
  }
  if (url.username || url.password) {
    throw new ScopeError('Credentials embedded in a URL are not accepted.');
  }
  const hostname = url.hostname;
  if (!hostname) throw new ScopeError('Target URL needs a hostname.');
  // Link-local and metadata destinations are never valid lab targets, even
  // when an operator adds a broad --allowed-origin entry by mistake.
  if (isLinkLocalOrMetadata(hostname)) {
    throw new ScopeError('Link-local and cloud metadata destinations are not valid lab targets.');
  }

  const exactOrigins = new Set(
    allowedOrigins
      .map((item) => {
        try { return new URL(item).origin; } catch { return null; }
      })
      .filter(Boolean),
  );
  if (exactOrigins.has(url.origin)) return url;

  if (isLoopbackHost(hostname)) return url;

  // Hostnames could resolve anywhere, including metadata services. Only IP
  // literals get private-network treatment; other names need an exact origin.
  if (allowPrivate && (net.isIPv4(bareHost(hostname)) || net.isIPv6(bareHost(hostname)))) {
    if (!isLinkLocalOrMetadata(hostname) && isPrivateLabHost(hostname)) return url;
  }

  throw new ScopeError(
    `Destination ${url.origin} is outside the lab scope. Use a loopback target or run with explicit private-lab mode.`,
  );
}

export function describeScope(options = {}) {
  return {
    loopbackOnly: !options.allowPrivate,
    allowPrivate: Boolean(options.allowPrivate),
    allowedOrigins: [...(options.allowedOrigins ?? [])],
  };
}

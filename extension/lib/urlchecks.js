/**
 * URL eligibility rules for the SCAMX extension.
 *
 * Extracted into its own module so these decisions are unit-testable without a
 * browser. They are the extension's privacy boundary: a URL that fails any check
 * here is never transmitted anywhere.
 */

/** Private, loopback, link-local and cloud-metadata hosts. */
export function isPrivateHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return true;

  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) return true;
  if (host === '::1' || host.startsWith('fe80:') || host.startsWith('fc') || host.startsWith('fd')) {
    return true;
  }
  if (/^127\./.test(host)) return true;
  if (/^10\./.test(host)) return true;
  if (/^192\.168\./.test(host)) return true;
  if (/^169\.254\./.test(host)) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(host)) return true;
  if (/^0\./.test(host)) return true;

  // Cloud instance metadata. Never scan or contact these.
  if (host === '169.254.169.254' || host === 'metadata.google.internal') return true;

  // A bare hostname with no dot is an intranet name, not a public site.
  if (!host.includes('.') && !host.includes(':')) return true;

  return false;
}

/**
 * Whether a URL may be sent to the backend.
 *
 * Returns `{ send: boolean, reason: string }` so the popup can explain exactly
 * why a page was skipped rather than appearing to have silently failed.
 */
export function evaluateUrl(url, config = {}) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return { send: false, reason: 'unparseable' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { send: false, reason: 'not_http' };
  }
  if (isPrivateHost(parsed.hostname)) {
    return { send: false, reason: 'private_host' };
  }

  const skip = config.skipHosts ?? [];
  const host = parsed.hostname.toLowerCase();
  if (skip.some((entry) => host === entry || host.endsWith(`.${entry}`))) {
    return { send: false, reason: 'skip_listed' };
  }

  // Never send the backend's own address to itself.
  if (config.backendUrl) {
    try {
      if (parsed.host === new URL(config.backendUrl).host) {
        return { send: false, reason: 'is_backend' };
      }
    } catch {
      /* a malformed configured URL surfaces when the request is attempted */
    }
  }

  return { send: true, reason: 'eligible' };
}

/** Bounded, TTL'd verdict cache. In memory only - never persisted. */
export function createCache({ max = 300, ttlMs = 10 * 60 * 1000, now = () => Date.now() } = {}) {
  const store = new Map();
  return {
    get(key) {
      const hit = store.get(key);
      if (!hit) return null;
      if (now() - hit.at > ttlMs) {
        store.delete(key);
        return null;
      }
      return hit.value;
    },
    set(key, value) {
      if (store.size >= max && !store.has(key)) {
        store.delete(store.keys().next().value);
      }
      store.set(key, { at: now(), value });
    },
    delete: (key) => store.delete(key),
    clear: () => store.clear(),
    get size() {
      return store.size;
    },
  };
}

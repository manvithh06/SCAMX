/**
 * Extension privacy-boundary tests.
 *
 * Run with: node --test extension/test/
 *
 * These assert the rules that decide whether a URL leaves the browser at all.
 * A regression here is a privacy bug, not a detection bug.
 */
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCache, evaluateUrl, isPrivateHost } from '../lib/urlchecks.js';

const config = { backendUrl: 'http://127.0.0.1:8000', skipHosts: ['localhost', '127.0.0.1'] };

test('public https pages are eligible', () => {
  for (const url of [
    'https://example.com/',
    'http://example.org/login?a=1',
    'https://sub.example.co.uk/path',
  ]) {
    assert.equal(evaluateUrl(url, config).send, true, url);
  }
});

test('non-http schemes are never sent', () => {
  for (const url of [
    'chrome://extensions',
    'file:///etc/passwd',
    'data:text/html,<h1>x</h1>',
    'about:blank',
    'javascript:alert(1)',
    'chrome-extension://abc/popup.html',
    'ftp://example.com/',
  ]) {
    const result = evaluateUrl(url, config);
    assert.equal(result.send, false, url);
    assert.ok(['not_http', 'unparseable', 'private_host'].includes(result.reason), result.reason);
  }
});

test('private, loopback and link-local hosts are never sent', () => {
  for (const host of [
    'localhost',
    'app.localhost',
    'printer.local',
    '127.0.0.1',
    '127.5.5.5',
    '10.0.0.7',
    '192.168.1.1',
    '172.16.0.1',
    '172.31.255.255',
    '169.254.1.1',
    '0.0.0.0',
    '[::1]',
    'intranet',
  ]) {
    assert.equal(isPrivateHost(host), true, host);
    assert.equal(evaluateUrl(`http://${host}/x`, config).send, false, host);
  }
});

test('public addresses just outside the private ranges remain eligible', () => {
  // 172.15 and 172.32 are public; only 172.16-172.31 is reserved.
  for (const host of ['172.15.0.1', '172.32.0.1', '11.0.0.1', '193.168.1.1', '126.0.0.1']) {
    assert.equal(isPrivateHost(host), false, host);
  }
});

test('cloud metadata endpoints are never sent', () => {
  assert.equal(isPrivateHost('169.254.169.254'), true);
  assert.equal(isPrivateHost('metadata.google.internal'), true);
});

test('skip-listed hosts and their subdomains are not sent', () => {
  const custom = { ...config, skipHosts: ['internal.example.com'] };
  assert.equal(evaluateUrl('https://internal.example.com/a', custom).reason, 'skip_listed');
  assert.equal(evaluateUrl('https://git.internal.example.com/a', custom).reason, 'skip_listed');
  // A host that merely *contains* the entry is not skipped.
  assert.equal(evaluateUrl('https://notinternal.example.org/a', custom).send, true);
});

test('the backend is never scanned by itself', () => {
  const custom = { backendUrl: 'https://scamx.example.com', skipHosts: [] };
  assert.equal(evaluateUrl('https://scamx.example.com/api/v1/health', custom).reason, 'is_backend');
});

test('a malformed backend URL does not block scanning', () => {
  const custom = { backendUrl: 'not a url', skipHosts: [] };
  assert.equal(evaluateUrl('https://example.com/', custom).send, true);
});

test('garbage input is rejected rather than throwing', () => {
  for (const url of ['', 'not a url', '://', null, undefined]) {
    assert.equal(evaluateUrl(url, config).send, false);
  }
});

// --- cache -----------------------------------------------------------------
test('cache returns stored values and expires them', () => {
  let clock = 1000;
  const cache = createCache({ max: 3, ttlMs: 500, now: () => clock });

  cache.set('a', { verdict: 'SAFE' });
  assert.deepEqual(cache.get('a'), { verdict: 'SAFE' });

  clock += 501;
  assert.equal(cache.get('a'), null, 'entry should expire');
});

test('cache evicts the oldest entry at capacity', () => {
  const cache = createCache({ max: 2, ttlMs: 10_000 });
  cache.set('a', 1);
  cache.set('b', 2);
  cache.set('c', 3);
  assert.equal(cache.size, 2);
  assert.equal(cache.get('a'), null);
  assert.equal(cache.get('c'), 3);
});

test('cache can be cleared, as it is when the backend changes', () => {
  const cache = createCache();
  cache.set('a', 1);
  cache.clear();
  assert.equal(cache.get('a'), null);
});

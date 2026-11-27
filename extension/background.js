/**
 * SCAMX extension service worker.
 *
 * Responsibilities, in order of importance:
 *
 *  1. Send nothing unless the user has explicitly enabled protection.
 *  2. Send only the URL, only to the backend the user configured, and only for
 *     top-level http(s) navigations to public hosts.
 *  3. Fail open. If the backend is unreachable or slow, browsing is never
 *     blocked - the toolbar reflects the error and the page is left alone.
 */

import { createCache, evaluateUrl } from './lib/urlchecks.js';

const DEFAULTS = {
  enabled: false,
  backendUrl: 'http://127.0.0.1:8000',
  warnOnDangerous: true,
  warnOnSuspicious: false,
  // Hosts never sent to the backend. Users add their own intranet here.
  skipHosts: ['localhost', '127.0.0.1'],
};

/** Verdict cache, keyed by URL. In memory only - never written to disk. */
const cache = createCache({ max: 300, ttlMs: 10 * 60 * 1000 });

const REQUEST_TIMEOUT_MS = 6000;

async function settings() {
  return { ...DEFAULTS, ...(await chrome.storage.local.get(Object.keys(DEFAULTS))) };
}

async function scanUrl(url, config) {
  const cached = cache.get(url);
  if (cached) return cached;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(`${config.backendUrl.replace(/\/$/, '')}/api/v1/scans/url`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      // URL only. No page content, no cookies, no credentials.
      body: JSON.stringify({ url }),
      credentials: 'omit',
      signal: controller.signal,
    });

    if (!response.ok) {
      let code = `http_${response.status}`;
      try {
        const body = await response.json();
        code = body?.error?.code ?? code;
      } catch {
        /* non-JSON error body */
      }
      const failure = { state: 'error', code };
      // A rate-limit answer is cached briefly so we stop hammering the server.
      if (code === 'rate_limited') cache.set(url, failure);
      return failure;
    }

    const scan = await response.json();
    const result = {
      state: 'ok',
      verdict: scan.verdict,
      riskScore: scan.risk_score,
      scanId: scan.id,
      summary: scan.explanation?.summary ?? '',
      reasons: (scan.evidence ?? [])
        .filter((item) => item.weight > 0)
        .slice(0, 4)
        .map((item) => item.label),
      limitations: (scan.explanation?.uncertainty ?? []).slice(0, 2),
    };
    cache.set(url, result);
    return result;
  } catch (error) {
    return {
      state: 'error',
      code: error.name === 'AbortError' ? 'timeout' : 'unreachable',
    };
  } finally {
    clearTimeout(timer);
  }
}

const BADGE = {
  DANGEROUS: { text: '!', color: '#d5213f' },
  SUSPICIOUS: { text: '?', color: '#c98500' },
  SAFE: { text: '', color: '#199e70' },
  INSUFFICIENT_EVIDENCE: { text: '-', color: '#6b7280' },
};

async function setBadge(tabId, result) {
  try {
    if (result.state === 'error') {
      await chrome.action.setBadgeText({ tabId, text: '' });
      await chrome.action.setTitle({ tabId, title: `SCAMX: backend ${result.code}` });
      return;
    }
    const badge = BADGE[result.verdict] ?? BADGE.INSUFFICIENT_EVIDENCE;
    await chrome.action.setBadgeText({ tabId, text: badge.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: badge.color });
    await chrome.action.setTitle({
      tabId,
      title: `SCAMX: ${result.verdict} (risk ${result.riskScore}/100)`,
    });
  } catch {
    // The tab can close mid-flight; nothing to recover.
  }
}

/** Per-tab latest result, so the popup can show the current page's status. */
const tabState = new Map();

async function handleNavigation(tabId, url) {
  const config = await settings();
  if (!config.enabled) {
    tabState.set(tabId, { state: 'disabled', url });
    await chrome.action.setBadgeText({ tabId, text: '' });
    await chrome.action.setTitle({ tabId, title: 'SCAMX: protection is off' });
    return;
  }
  const eligibility = evaluateUrl(url, config);
  if (!eligibility.send) {
    tabState.set(tabId, { state: 'skipped', url, reason: eligibility.reason });
    await chrome.action.setBadgeText({ tabId, text: '' });
    await chrome.action.setTitle({ tabId, title: 'SCAMX: this address is not checked' });
    return;
  }

  const result = await scanUrl(url, config);
  tabState.set(tabId, { ...result, url });
  await setBadge(tabId, result);

  const shouldWarn =
    result.state === 'ok' &&
    ((result.verdict === 'DANGEROUS' && config.warnOnDangerous) ||
      (result.verdict === 'SUSPICIOUS' && config.warnOnSuspicious));

  if (!shouldWarn) return;

  try {
    await chrome.tabs.sendMessage(tabId, { type: 'SCAMX_WARN', payload: result });
  } catch {
    // The content script may not be present (e.g. a restricted page). The
    // badge still carries the verdict, so the user is not left uninformed.
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  // `status: 'loading'` with a url fires on both full navigations and SPA
  // history updates, which is what we want to re-check.
  if (!changeInfo.url && changeInfo.status !== 'loading') return;
  const url = changeInfo.url ?? tab.url;
  if (!url) return;
  void handleNavigation(tabId, url);
});

chrome.tabs.onRemoved.addListener((tabId) => tabState.delete(tabId));

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === 'SCAMX_GET_STATE') {
    void (async () => {
      const config = await settings();
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      sendResponse({
        config,
        tab: tab ? { id: tab.id, url: tab.url, title: tab.title } : null,
        state: tab ? (tabState.get(tab.id) ?? null) : null,
      });
    })();
    return true; // keep the message channel open for the async reply
  }

  if (message?.type === 'SCAMX_RESCAN') {
    void (async () => {
      const config = await settings();
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab?.url) {
        sendResponse({ state: 'error', code: 'no_tab' });
        return;
      }
      cache.delete(tab.url);
      const eligibility = evaluateUrl(tab.url, config);
      if (!eligibility.send) {
        sendResponse({ state: 'skipped', url: tab.url, reason: eligibility.reason });
        return;
      }
      const result = await scanUrl(tab.url, config);
      tabState.set(tab.id, { ...result, url: tab.url });
      await setBadge(tab.id, result);
      sendResponse({ ...result, url: tab.url });
    })();
    return true;
  }

  if (message?.type === 'SCAMX_CLEAR_CACHE') {
    cache.clear();
    sendResponse({ cleared: true });
    return false;
  }

  return false;
});

chrome.runtime.onInstalled.addListener(async () => {
  // Seed defaults without overwriting anything the user already set.
  const existing = await chrome.storage.local.get(Object.keys(DEFAULTS));
  const missing = Object.fromEntries(
    Object.entries(DEFAULTS).filter(([key]) => existing[key] === undefined),
  );
  if (Object.keys(missing).length) await chrome.storage.local.set(missing);
});

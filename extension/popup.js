/**
 * Toolbar popup.
 *
 * All DOM is created programmatically with `textContent`. The popup displays
 * values that originated in an attacker-controlled page (the URL, and evidence
 * labels quoting it), so none of it is interpolated into HTML.
 */

const statusEl = document.getElementById('status');
const enabledEl = document.getElementById('enabled');
const enabledLabel = document.getElementById('enabled-label');

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function clear() {
  statusEl.replaceChildren();
}

const PILL = {
  DANGEROUS: ['pill pill-dangerous', 'Dangerous'],
  SUSPICIOUS: ['pill pill-suspicious', 'Suspicious'],
  SAFE: ['pill pill-safe', 'Safe'],
  INSUFFICIENT_EVIDENCE: ['pill pill-unknown', 'Not enough evidence'],
};

function renderResult(state, tab) {
  clear();

  if (!state || state.state === 'disabled') {
    statusEl.appendChild(
      el('p', 'muted', 'Protection is off. Turn it on above to check pages as you browse. Nothing is sent to the backend while it is off.'),
    );
    return;
  }

  if (state.state === 'skipped') {
    statusEl.appendChild(
      el('p', 'muted', 'This address is not checked: it is a local, private or skip-listed host, or not an http(s) page.'),
    );
    return;
  }

  if (state.state === 'error') {
    const message =
      state.code === 'unreachable'
        ? 'Could not reach the SCAMX backend. Check that it is running and that the address in Settings is right.'
        : state.code === 'timeout'
          ? 'The backend did not respond in time. The page was left alone.'
          : state.code === 'rate_limited'
            ? 'The backend is rate limiting requests. Try again shortly.'
            : `The backend returned an error (${state.code}).`;
    statusEl.appendChild(el('p', 'muted', message));
    statusEl.appendChild(
      el('p', 'caveat', 'SCAMX fails open: when the check cannot run, your browsing is never blocked.'),
    );
    return;
  }

  const [pillClass, pillText] = PILL[state.verdict] ?? PILL.INSUFFICIENT_EVIDENCE;

  const row = el('div', 'verdict');
  row.appendChild(el('span', pillClass, pillText));
  if (state.verdict !== 'INSUFFICIENT_EVIDENCE') {
    row.appendChild(el('span', 'score', `risk ${state.riskScore}/100`));
  }
  statusEl.appendChild(row);

  if (tab?.url) {
    try {
      statusEl.appendChild(el('p', 'host', new URL(tab.url).hostname));
    } catch {
      /* unparseable tab url */
    }
  }

  if (state.summary) statusEl.appendChild(el('p', 'summary', state.summary));

  if (Array.isArray(state.reasons) && state.reasons.length) {
    const list = el('ul', 'reasons');
    state.reasons.forEach((reason) => list.appendChild(el('li', null, String(reason))));
    statusEl.appendChild(list);
  }

  if (state.scanId) {
    chrome.storage.local.get('backendUrl').then(({ backendUrl }) => {
      const link = el('a', 'link', 'Open full investigation');
      link.href = `${(backendUrl ?? 'http://127.0.0.1:8000').replace(/\/$/, '')}/api/v1/scans/${state.scanId}`;
      link.target = '_blank';
      link.rel = 'noreferrer noopener';
      statusEl.appendChild(link);
    });
  }

  statusEl.appendChild(
    el(
      'p',
      'caveat',
      'Judges the address only - the page was not read. It misses roughly a third of malicious URLs, so a Safe result is not a guarantee.',
    ),
  );
}

function setToggleLabel(enabled) {
  enabledEl.checked = enabled;
  enabledLabel.textContent = enabled ? 'On' : 'Off';
}

async function refresh() {
  const response = await chrome.runtime.sendMessage({ type: 'SCAMX_GET_STATE' });
  setToggleLabel(Boolean(response?.config?.enabled));
  renderResult(response?.state, response?.tab);
}

enabledEl.addEventListener('change', async () => {
  await chrome.storage.local.set({ enabled: enabledEl.checked });
  setToggleLabel(enabledEl.checked);
  if (enabledEl.checked) {
    clear();
    statusEl.appendChild(el('p', 'muted', 'Protection on. Scanning this page...'));
    const result = await chrome.runtime.sendMessage({ type: 'SCAMX_RESCAN' });
    const response = await chrome.runtime.sendMessage({ type: 'SCAMX_GET_STATE' });
    renderResult(result, response?.tab);
  } else {
    renderResult({ state: 'disabled' }, null);
  }
});

document.getElementById('rescan').addEventListener('click', async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  clear();
  statusEl.appendChild(el('p', 'muted', 'Scanning...'));
  const result = await chrome.runtime.sendMessage({ type: 'SCAMX_RESCAN' });
  const response = await chrome.runtime.sendMessage({ type: 'SCAMX_GET_STATE' });
  renderResult(result, response?.tab);
  button.disabled = false;
});

document.getElementById('options').addEventListener('click', () => {
  chrome.runtime.openOptionsPage();
});

void refresh();

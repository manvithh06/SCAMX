/** Options page. Persists to chrome.storage.local and validates the backend URL. */

const DEFAULTS = {
  enabled: false,
  backendUrl: 'http://127.0.0.1:8000',
  warnOnDangerous: true,
  warnOnSuspicious: false,
  skipHosts: ['localhost', '127.0.0.1'],
};

const checkboxes = ['enabled', 'warnOnDangerous', 'warnOnSuspicious'];
const savedEl = document.getElementById('saved');
const resultEl = document.getElementById('test-result');

let savedTimer;
function flashSaved(message = 'Saved') {
  savedEl.textContent = message;
  clearTimeout(savedTimer);
  savedTimer = setTimeout(() => {
    savedEl.textContent = '';
  }, 1600);
}

function parseHosts(text) {
  return text
    .split('\n')
    .map((line) => line.trim().toLowerCase())
    // Accept a pasted URL and keep only its host.
    .map((line) => {
      if (!line) return '';
      try {
        return line.includes('://') ? new URL(line).hostname : line;
      } catch {
        return line;
      }
    })
    .filter(Boolean);
}

/** Only http(s) is accepted; the extension must not be pointed at a file:// or data: URL. */
function normaliseBackendUrl(value) {
  const trimmed = value.trim().replace(/\/+$/, '');
  if (!trimmed) return { ok: false, error: 'Enter the address of your SCAMX server.' };
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'That is not a valid URL. Example: http://127.0.0.1:8000' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'The address must start with http:// or https://' };
  }
  return { ok: true, value: `${parsed.protocol}//${parsed.host}` };
}

async function load() {
  const config = { ...DEFAULTS, ...(await chrome.storage.local.get(Object.keys(DEFAULTS))) };
  checkboxes.forEach((key) => {
    document.getElementById(key).checked = Boolean(config[key]);
  });
  document.getElementById('backendUrl').value = config.backendUrl;
  document.getElementById('skipHosts').value = (config.skipHosts ?? []).join('\n');
}

checkboxes.forEach((key) => {
  document.getElementById(key).addEventListener('change', async (event) => {
    await chrome.storage.local.set({ [key]: event.target.checked });
    flashSaved();
  });
});

document.getElementById('backendUrl').addEventListener('change', async (event) => {
  const result = normaliseBackendUrl(event.target.value);
  if (!result.ok) {
    resultEl.textContent = result.error;
    resultEl.className = 'result bad';
    return;
  }
  event.target.value = result.value;
  await chrome.storage.local.set({ backendUrl: result.value });
  // A different backend invalidates every cached verdict.
  await chrome.runtime.sendMessage({ type: 'SCAMX_CLEAR_CACHE' });
  resultEl.textContent = '';
  resultEl.className = 'result';
  flashSaved();
});

document.getElementById('skipHosts').addEventListener('change', async (event) => {
  const hosts = parseHosts(event.target.value);
  event.target.value = hosts.join('\n');
  await chrome.storage.local.set({ skipHosts: hosts });
  flashSaved();
});

document.getElementById('test').addEventListener('click', async () => {
  const result = normaliseBackendUrl(document.getElementById('backendUrl').value);
  if (!result.ok) {
    resultEl.textContent = result.error;
    resultEl.className = 'result bad';
    return;
  }

  resultEl.textContent = 'Testing...';
  resultEl.className = 'result';

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const response = await fetch(`${result.value}/api/v1/health`, {
      credentials: 'omit',
      signal: controller.signal,
    });
    if (!response.ok) {
      resultEl.textContent = `Reached the server, but it returned HTTP ${response.status}.`;
      resultEl.className = 'result bad';
      return;
    }
    const health = await response.json();
    const unavailable = Object.entries(health.models ?? {})
      .filter(([, ok]) => !ok)
      .map(([name]) => name);
    resultEl.textContent =
      `Connected. SCAMX v${health.version} (${health.status}).` +
      (unavailable.length
        ? ` Models unavailable: ${unavailable.join(', ')} - URL checks will be heuristic-only.`
        : ' URL model loaded.');
    resultEl.className = 'result ok';
  } catch (error) {
    resultEl.textContent =
      error.name === 'AbortError'
        ? 'No response within 5 seconds. Is the backend running?'
        : 'Could not reach that address. Check the backend is running and the URL is right.';
    resultEl.className = 'result bad';
  } finally {
    clearTimeout(timer);
  }
});

void load();

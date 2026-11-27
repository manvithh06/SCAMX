/**
 * In-page warning banner.
 *
 * Everything is built with `document.createElement` and `textContent`. The
 * banner displays a verdict about a hostile page while running in that page, so
 * no string from the scan result is ever assigned to `innerHTML` - a reason
 * label echoing attacker-chosen text must not be able to inject markup.
 *
 * The banner is also attached to a closed shadow root, so the host page's CSS
 * cannot restyle it into invisibility.
 */

const HOST_ID = 'scamx-warning-host';

function buildBanner(shadow, payload, onDismiss) {
  const wrap = document.createElement('div');
  wrap.className = `scamx-banner scamx-${(payload.verdict || 'unknown').toLowerCase()}`;

  const icon = document.createElement('div');
  icon.className = 'scamx-icon';
  icon.textContent = payload.verdict === 'DANGEROUS' ? '!' : '?';
  icon.setAttribute('aria-hidden', 'true');

  const body = document.createElement('div');
  body.className = 'scamx-body';

  const title = document.createElement('p');
  title.className = 'scamx-title';
  title.textContent =
    payload.verdict === 'DANGEROUS'
      ? 'SCAMX: this page shows strong signs of a scam'
      : 'SCAMX: this page has some characteristics of a scam';
  body.appendChild(title);

  const score = document.createElement('p');
  score.className = 'scamx-score';
  score.textContent = `Risk score ${payload.riskScore}/100 - a composite from SCAMX's documented weighting, not a probability.`;
  body.appendChild(score);

  if (Array.isArray(payload.reasons) && payload.reasons.length) {
    const list = document.createElement('ul');
    list.className = 'scamx-reasons';
    payload.reasons.forEach((reason) => {
      const item = document.createElement('li');
      // textContent, never innerHTML.
      item.textContent = String(reason);
      list.appendChild(item);
    });
    body.appendChild(list);
  }

  const caveat = document.createElement('p');
  caveat.className = 'scamx-caveat';
  caveat.textContent =
    'This judges the address only - SCAMX did not read this page. It also misses roughly a third of malicious URLs, so no warning is not an all-clear.';
  body.appendChild(caveat);

  const actions = document.createElement('div');
  actions.className = 'scamx-actions';

  const back = document.createElement('button');
  back.className = 'scamx-btn scamx-btn-primary';
  back.type = 'button';
  back.textContent = 'Go back';
  back.addEventListener('click', () => {
    if (history.length > 1) history.back();
    else window.location.href = 'about:blank';
  });

  const proceed = document.createElement('button');
  proceed.className = 'scamx-btn scamx-btn-ghost';
  proceed.type = 'button';
  proceed.textContent = 'I understand the risk, continue';
  proceed.addEventListener('click', onDismiss);

  actions.appendChild(back);
  actions.appendChild(proceed);
  body.appendChild(actions);

  wrap.appendChild(icon);
  wrap.appendChild(body);
  shadow.appendChild(wrap);

  // Move focus to the banner so a keyboard user lands on the warning, not on
  // whatever the hostile page wanted focused.
  back.focus({ preventScroll: true });
}

function showWarning(payload) {
  document.getElementById(HOST_ID)?.remove();

  const host = document.createElement('div');
  host.id = HOST_ID;
  // 'closed' so the page cannot reach in and alter or remove the contents.
  const shadow = host.attachShadow({ mode: 'closed' });

  const style = document.createElement('style');
  style.textContent = BANNER_CSS;
  shadow.appendChild(style);

  const container = document.createElement('div');
  container.setAttribute('role', 'alertdialog');
  container.setAttribute('aria-live', 'assertive');
  container.setAttribute('aria-label', 'SCAMX scam warning');
  shadow.appendChild(container);

  buildBanner(container, payload, () => host.remove());

  (document.body ?? document.documentElement).appendChild(host);
}

chrome.runtime.onMessage.addListener((message) => {
  if (message?.type === 'SCAMX_WARN' && message.payload) {
    // document_start can run before <body> exists.
    if (document.body) showWarning(message.payload);
    else document.addEventListener('DOMContentLoaded', () => showWarning(message.payload), { once: true });
  }
  return false;
});

/**
 * Styles live here rather than only in warning.css because a closed shadow root
 * does not inherit the page-level stylesheet the manifest injects. Keeping them
 * inline guarantees the banner renders correctly even on a page that blocks
 * external styles.
 */
const BANNER_CSS = `
  :host { all: initial; }
  * { box-sizing: border-box; }
  .scamx-banner {
    position: fixed; inset: 12px 12px auto 12px; z-index: 2147483647;
    display: flex; gap: 14px; padding: 16px 18px;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: #0c1322; color: #e2e8f0;
    border: 1px solid #1c2740; border-radius: 12px;
    box-shadow: 0 16px 48px -12px rgba(0,0,0,0.75);
    animation: scamx-in 220ms cubic-bezier(0.16,1,0.3,1) both;
  }
  @media (prefers-reduced-motion: reduce) { .scamx-banner { animation: none; } }
  @keyframes scamx-in { from { opacity: 0; transform: translateY(-8px); } to { opacity: 1; transform: none; } }
  .scamx-dangerous { border-color: rgba(213,33,63,0.5); }
  .scamx-suspicious { border-color: rgba(201,133,0,0.5); }
  .scamx-icon {
    flex: 0 0 auto; width: 30px; height: 30px; border-radius: 8px;
    display: grid; place-items: center; font-weight: 700; font-size: 17px;
  }
  .scamx-dangerous .scamx-icon { background: rgba(213,33,63,0.15); color: #fb7185; }
  .scamx-suspicious .scamx-icon { background: rgba(201,133,0,0.15); color: #fbbf24; }
  .scamx-body { min-width: 0; flex: 1 1 auto; }
  .scamx-title { margin: 0; font-size: 14px; font-weight: 600; color: #fff; line-height: 1.35; }
  .scamx-score { margin: 5px 0 0; font-size: 11px; color: #94a3b8; line-height: 1.5; }
  .scamx-reasons { margin: 9px 0 0; padding-left: 16px; }
  .scamx-reasons li { font-size: 12px; color: #cbd5e1; line-height: 1.6; }
  .scamx-caveat { margin: 9px 0 0; font-size: 10.5px; color: #64748b; line-height: 1.55; }
  .scamx-actions { margin-top: 13px; display: flex; flex-wrap: wrap; gap: 8px; }
  .scamx-btn {
    font: inherit; font-size: 12px; padding: 7px 13px; border-radius: 8px;
    cursor: pointer; border: 1px solid transparent; transition: background 140ms;
  }
  .scamx-btn:focus-visible { outline: 2px solid #2dd4bf; outline-offset: 2px; }
  .scamx-btn-primary { background: #14b8a6; color: #04121a; font-weight: 600; }
  .scamx-btn-primary:hover { background: #2dd4bf; }
  .scamx-btn-ghost { background: transparent; color: #94a3b8; border-color: #1c2740; }
  .scamx-btn-ghost:hover { background: rgba(255,255,255,0.05); color: #e2e8f0; }
  @media (max-width: 520px) { .scamx-banner { inset: 8px 8px auto 8px; padding: 13px; } }
`;

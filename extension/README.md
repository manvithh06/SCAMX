# SCAMX "Before You Click" extension

A Chrome Manifest V3 extension that checks the URL of the page you have just
navigated to against **your own** SCAMX backend, and shows an in-page warning
when the verdict is DANGEROUS.

## Install (unpacked)

1. Start the SCAMX backend (default `http://127.0.0.1:8000`).
2. Open `chrome://extensions`.
3. Enable **Developer mode** (top right).
4. Click **Load unpacked** and select this `extension/` directory.
5. Click the SCAMX toolbar icon, then **Open settings**.
6. Confirm the backend URL and switch **protection** on. It is **off by
   default** — the extension sends nothing until you enable it.

## What it sends, and what it never sends

**Sends**, only while protection is enabled:

- The URL of a top-level page you navigate to, as the JSON body of a single
  `POST /api/v1/scans/url` to the backend address *you* configured.

**Never sends:**

- Page content, text, forms, passwords, cookies or any credential.
- Browsing history. There is no background collection: a URL is checked at the
  moment you navigate, the verdict is cached in memory, and nothing is
  transmitted anywhere else.
- Anything at all to a third party. The only network destination is the backend
  URL in your settings.

URLs are also skipped entirely (never sent) when they are not `http`/`https`,
when the host is a private or loopback address, or when the host is on your
skip list.

## Known limitations — please read

- **It cannot detect every malicious site.** The backend's URL model is
  structural: it judges the shape of the address and never fetches the page.
  Its measured recall on held-out data is roughly 65%, so **a missing warning
  is not an all-clear**. Treat the absence of a warning as "nothing obvious",
  not as "this site is safe".
- **Navigation checks are asynchronous.** The extension is notified after
  Chrome has already started loading the page. The warning therefore appears
  *shortly after* the page begins rendering, typically within a few hundred
  milliseconds on a local backend. It is a "stop and reconsider" prompt, not a
  blocking gate, and it cannot prevent a drive-by load that completes first.
- **Single-page apps** that change the URL without a full navigation are
  re-checked on history updates, but a site can change its displayed content
  without any URL change at all, which the extension cannot see.
- **No warning is shown when the backend is unreachable.** The extension fails
  open by design: it will not block your browsing because a dev server is down.
  The toolbar icon shows the error state instead.
- **Only top-level frames** are checked. Embedded iframes are not.

## Files

| File | Purpose |
|---|---|
| `manifest.json` | MV3 manifest; minimal permissions |
| `background.js` | Service worker: navigation hooks, scan calls, verdict cache |
| `content.js` | Injects the in-page warning banner on request |
| `warning.css` | Styles for that banner, namespaced to avoid clashing with the page |
| `popup.html` / `popup.js` | Toolbar popup: current page status, enable/disable |
| `options.html` / `options.js` | Backend URL, protection toggle, skip list |

## Why `tabs` and not `webNavigation`

`tabs` with `onUpdated` is sufficient to observe a top-level URL change and
carries a narrower grant than `webNavigation`, which would also expose
subframe and transition detail the extension does not use.

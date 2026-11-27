"""Email (.eml / pasted text) parsing and header authenticity analysis.

Only what the message itself says is examined. No DNS query is made, so SPF,
DKIM and DMARC results are reported *as claimed by the receiving server* in
`Authentication-Results` - and clearly labelled as such, because that header is
trivially forgeable in a message that was never actually delivered anywhere.

Attachments are never decoded or executed; only their declared names and
content types are reported.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_bytes, message_from_string, policy
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr

# Attachment types commonly used to deliver malware. Reported as context on the
# declared type only - we do not inspect file contents.
RISKY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe", ".js",
        ".jse", ".wsf", ".wsh", ".msi", ".msp", ".hta", ".cpl", ".jar", ".apk",
        ".iso", ".img", ".lnk", ".ps1", ".reg", ".dll",
    }
)

# <a href="real">displayed</a> - the classic mismatch.
_ANCHOR_RE = re.compile(
    r"""<a\s[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""",
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^>]+>")
_AUTH_RESULT_RE = re.compile(r"(?i)\b(spf|dkim|dmarc)\s*=\s*([a-z]+)")


@dataclass(slots=True)
class EmailAnalysis:
    parsed: bool = False
    parse_error: str | None = None

    # --- Headers (observed) ---
    subject: str = ""
    from_address: str = ""
    from_display_name: str = ""
    reply_to: str = ""
    return_path: str = ""
    to_addresses: tuple[str, ...] = ()
    date: str = ""
    message_id: str = ""
    received_count: int = 0

    # --- Derived indicators ---
    from_domain: str = ""
    reply_to_domain: str = ""
    return_path_domain: str = ""
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False
    # Display name contains an email address or brand that differs from From.
    display_name_spoof: bool = False
    display_name_claimed_domain: str = ""

    # Authentication results as *claimed* by headers, not verified by us.
    auth_results: dict[str, str] = field(default_factory=dict)
    has_auth_results_header: bool = False

    # --- Body ---
    text_body: str = ""
    html_present: bool = False
    body_urls: tuple[str, ...] = ()
    # (displayed_text, actual_href) pairs where the two disagree.
    link_text_mismatches: tuple[tuple[str, str], ...] = ()

    attachments: tuple[dict[str, str], ...] = ()
    risky_attachments: tuple[str, ...] = ()

    notes: list[str] = field(default_factory=list)


def _domain_of_address(address: str) -> str:
    if "@" not in (address or ""):
        return ""
    return address.rsplit("@", 1)[-1].strip().lower().strip(">").strip()


def _registrable(domain: str) -> str:
    """Registered domain for a mail domain, so `mail.sbi.co.in` == `sbi.co.in`."""
    if not domain:
        return ""
    from app.analyzers.url_features import _EXTRACT

    return (_EXTRACT(domain).registered_domain or domain).lower()


def parse_email(raw: str | bytes) -> EmailAnalysis:
    """Parse an email and extract authenticity indicators.

    Accepts a full RFC 822 message (an uploaded `.eml`) or pasted text. Pasted
    text without headers still parses - it simply yields a body-only analysis.
    """
    analysis = EmailAnalysis()
    try:
        if isinstance(raw, bytes):
            msg: EmailMessage = message_from_bytes(raw, policy=policy.default)  # type: ignore[assignment]
        else:
            msg = message_from_string(raw, policy=policy.default)  # type: ignore[assignment]
    except Exception as exc:  # noqa: BLE001 - malformed mail must not 500
        analysis.parse_error = f"The email could not be parsed: {exc}"
        return analysis

    analysis.parsed = True

    def header(name: str) -> str:
        try:
            value = msg.get(name, "")
            return str(value).strip() if value else ""
        except Exception:  # noqa: BLE001 - defective headers are common
            return ""

    analysis.subject = header("Subject")[:500]
    analysis.date = header("Date")[:120]
    analysis.message_id = header("Message-ID")[:200]

    display, addr = parseaddr(header("From"))
    analysis.from_display_name = (display or "")[:200]
    analysis.from_address = (addr or "").lower()[:320]
    analysis.from_domain = _domain_of_address(analysis.from_address)

    _, reply_addr = parseaddr(header("Reply-To"))
    analysis.reply_to = (reply_addr or "").lower()[:320]
    analysis.reply_to_domain = _domain_of_address(analysis.reply_to)

    _, rp_addr = parseaddr(header("Return-Path"))
    analysis.return_path = (rp_addr or "").lower()[:320]
    analysis.return_path_domain = _domain_of_address(analysis.return_path)

    analysis.to_addresses = tuple(
        a.lower()[:320] for _, a in getaddresses([header("To")]) if a
    )[:20]
    analysis.received_count = len(msg.get_all("Received") or [])

    # --- Mismatch detection, compared at the registrable-domain level so that
    # sbi.co.in vs mail.sbi.co.in is not reported as a mismatch. ---
    from_reg = _registrable(analysis.from_domain)
    if analysis.reply_to_domain:
        analysis.reply_to_mismatch = _registrable(analysis.reply_to_domain) != from_reg
    if analysis.return_path_domain:
        analysis.return_path_mismatch = (
            _registrable(analysis.return_path_domain) != from_reg
        )

    # Display-name spoofing: the visible name asserts an address or domain that
    # is not the actual sending domain.
    name = analysis.from_display_name
    if name:
        embedded = re.search(r"[\w.\-+]+@([\w.\-]+\.[a-z]{2,})", name, re.IGNORECASE)
        if embedded:
            claimed = _registrable(embedded.group(1).lower())
            if claimed and claimed != from_reg:
                analysis.display_name_spoof = True
                analysis.display_name_claimed_domain = claimed
        else:
            from app.analyzers.domain_dna import load_brands

            folded = name.lower()
            for brand in load_brands():
                if any(kw in folded for kw in brand.keywords):
                    official = {_registrable(d) for d in brand.domains}
                    if from_reg and from_reg not in official:
                        analysis.display_name_spoof = True
                        analysis.display_name_claimed_domain = sorted(official)[0]
                    break

    # --- Authentication-Results (claimed, never verified here) ---
    auth_raw = " ".join(msg.get_all("Authentication-Results") or [])
    if auth_raw:
        analysis.has_auth_results_header = True
        for mech, result in _AUTH_RESULT_RE.findall(auth_raw):
            analysis.auth_results.setdefault(mech.lower(), result.lower())
    else:
        analysis.notes.append(
            "The message carries no Authentication-Results header, so SPF, DKIM "
            "and DMARC status is unknown. SCAMX does not perform DNS lookups."
        )

    # --- Body ---
    text_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[dict[str, str]] = []

    try:
        parts = msg.walk() if msg.is_multipart() else [msg]
        for part in parts:
            if part.get_content_maintype() == "multipart":
                continue
            disposition = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            if disposition == "attachment" or filename:
                attachments.append(
                    {
                        "filename": str(filename or "(unnamed)")[:200],
                        "content_type": str(part.get_content_type())[:100],
                    }
                )
                continue
            ctype = part.get_content_type()
            try:
                payload = part.get_content()
            except Exception:  # noqa: BLE001 - undecodable part
                continue
            if not isinstance(payload, str):
                continue
            if ctype == "text/html":
                html_parts.append(payload)
            elif ctype == "text/plain":
                text_parts.append(payload)
    except Exception as exc:  # noqa: BLE001
        analysis.notes.append(f"Part of the message body could not be read: {exc}")

    analysis.attachments = tuple(attachments[:25])
    analysis.risky_attachments = tuple(
        a["filename"]
        for a in attachments
        if any(a["filename"].lower().endswith(ext) for ext in RISKY_EXTENSIONS)
    )

    analysis.html_present = bool(html_parts)
    html_joined = "\n".join(html_parts)

    # Anchor text vs href mismatch, from the HTML source. We never render it.
    mismatches: list[tuple[str, str]] = []
    if html_joined:
        from app.analyzers.url_features import extract_features

        for href, inner in _ANCHOR_RE.findall(html_joined)[:100]:
            shown = _TAG_RE.sub("", inner).strip()
            if not shown or len(shown) > 200:
                continue
            # Only meaningful when the visible text is itself a URL or domain.
            if not re.search(r"(?i)(https?://|www\.|\.[a-z]{2,}(/|$))", shown):
                continue
            actual_dom = extract_features(href).registered_domain
            shown_dom = extract_features(shown).registered_domain
            if actual_dom and shown_dom and actual_dom != shown_dom:
                mismatches.append((shown[:120], href[:300]))
    analysis.link_text_mismatches = tuple(mismatches[:10])

    # Plain-text body for the text analyzer. HTML is reduced to text by
    # stripping tags - never rendered, never parsed as markup.
    if text_parts:
        analysis.text_body = "\n".join(text_parts)
    elif html_joined:
        analysis.text_body = _TAG_RE.sub(" ", html_joined)
    analysis.text_body = analysis.text_body[:200_000]

    from app.analyzers.extractors import extract_urls

    # Destinations come from real hrefs and from the plain-text part only.
    #
    # Anchor *display text* is deliberately excluded. In a phishing email the
    # visible text is frequently a legitimate address ("https://onlinesbi.sbi/login")
    # while the href points elsewhere. Treating that decoration as a destination
    # would let an attacker earn trusted-domain credit - and so soften the
    # verdict - purely by typing a real bank's URL into the link text.
    displayed_only = {shown for shown, _ in analysis.link_text_mismatches}

    urls: list[str] = []
    if text_parts:
        # Real plain-text part: any URL in it is genuinely clickable.
        urls.extend(extract_urls("\n".join(text_parts)))
    for href, _ in _ANCHOR_RE.findall(html_joined)[:100] if html_joined else []:
        if href.lower().startswith(("http://", "https://")) and href not in urls:
            urls.append(href)
    if not urls and not html_joined:
        urls.extend(extract_urls(analysis.text_body))

    analysis.body_urls = tuple(u for u in urls if u not in displayed_only)[:50]

    if not analysis.from_address and analysis.received_count == 0:
        analysis.notes.append(
            "No email headers were found. This looks like a pasted message body, "
            "so sender authenticity could not be assessed - only the text was."
        )

    return analysis

"""Turn URL/domain analysis into weighted Evidence.

Weights are expert-assigned, not fitted, and every one is justified in the
`detail` text the user sees. Two rules govern this module:

* **HTTPS is never a safety signal.** A valid certificate costs nothing and most
  phishing sites have one. Scheme is reported as context with weight 0.
* **Novelty is not guilt.** We do not query WHOIS, so we never claim a domain is
  "newly registered", and we do not penalise a domain merely for being unknown
  to us. Absence of evidence is reported as absence of evidence.
"""
from __future__ import annotations

from app.analyzers.domain_dna import DomainDna, analyze_domain
from app.analyzers.url_features import UrlFeatures, extract_features
from app.db.models.enums import EvidenceKind, EvidenceSource, Severity
from app.services.risk_engine import Evidence


def analyze_url(raw_url: str) -> tuple[UrlFeatures, DomainDna]:
    """Parse a URL and analyse its domain. Purely passive."""
    features = extract_features(raw_url)
    if not features.parse_ok:
        return features, DomainDna()
    dna = analyze_domain(
        host=features.host,
        registered_domain=features.registered_domain,
        suffix=features.suffix,
        subdomain=features.subdomain,
        decoded_host=features.decoded_host,
    )
    return features, dna


def build_url_evidence(f: UrlFeatures, d: DomainDna) -> list[Evidence]:
    """Derive Evidence items from structural URL and domain facts."""
    out: list[Evidence] = []

    def add(
        code: str,
        label: str,
        detail: str,
        severity: str,
        weight: float,
        family: str,
        kind: str = EvidenceKind.OBSERVATION,
        source: str = EvidenceSource.HEURISTIC,
        matches: tuple[str, ...] = (),
    ) -> None:
        out.append(
            Evidence(
                code=code,
                label=label,
                detail=detail,
                severity=severity,
                weight=weight,
                kind=kind,
                source=source,
                family=family,
                matches=matches,
            )
        )

    # --- Allowlist: strong benign evidence ---
    if d.is_allowlisted:
        add(
            "domain.allowlisted",
            f"Official {d.allowlisted_brand} domain",
            (
                f"'{f.registered_domain}' is on SCAMX's reference list of "
                f"legitimate {d.allowlisted_brand} domains. This confirms the "
                "domain, not the specific page, and the list is a curated "
                "reference rather than an exhaustive registry."
            ),
            Severity.INFO,
            -50.0,
            "benign_allowlist",
            source=EvidenceSource.PARSER,
            matches=(f.registered_domain,),
        )

    # --- Brand impersonation ---
    for match in d.brand_matches[:3]:
        if match.kind == "token":
            add(
                "domain.brand_token_mismatch",
                f"Hostname borrows the {match.brand} name",
                match.detail,
                Severity.HIGH,
                32.0,
                "brand_impersonation",
                source=EvidenceSource.PARSER,
                matches=(match.matched_on, f.registered_domain),
            )
        else:
            add(
                "domain.brand_lookalike",
                f"Domain closely resembles {match.brand}",
                match.detail,
                Severity.HIGH,
                round(16.0 + 18.0 * match.similarity, 2),
                "brand_impersonation",
                kind=EvidenceKind.INFERENCE,
                source=EvidenceSource.HEURISTIC,
                matches=(match.matched_on, f"similarity={match.similarity}"),
            )

    # --- Unicode / encoding tricks ---
    if d.mixed_scripts:
        add(
            "domain.mixed_scripts",
            "Hostname mixes multiple alphabets",
            (
                "The hostname combines characters from "
                f"{', '.join(s.title() for s in d.mixed_scripts)} alphabets. This is "
                "how lookalike domains are built: the result is visually "
                "indistinguishable from the real name but resolves elsewhere."
            ),
            Severity.HIGH,
            26.0,
            "brand_impersonation",
            source=EvidenceSource.PARSER,
            matches=d.mixed_scripts,
        )
    elif f.is_punycode:
        add(
            "domain.punycode",
            "Hostname uses punycode (internationalised) encoding",
            (
                f"The hostname is stored as '{f.host}' and displays as "
                f"'{f.decoded_host}'. Punycode is a legitimate standard for "
                "non-Latin domain names, so this is context rather than a "
                "problem by itself - but it is also the mechanism behind "
                "lookalike domains, so check the displayed name carefully."
            ),
            Severity.LOW,
            8.0,
            "url_structure",
            source=EvidenceSource.PARSER,
            matches=(f.host, f.decoded_host),
        )

    # --- Host form ---
    if f.has_ip_host:
        add(
            "url.ip_address_host",
            "Link points at a raw IP address",
            (
                f"The link targets {f.host} directly instead of a domain name. "
                "Real services use named domains; a bare IP avoids leaving a "
                "registration trail and cannot present a matching certificate."
            ),
            Severity.HIGH,
            22.0,
            "url_hosting",
            source=EvidenceSource.PARSER,
            matches=(f.host,),
        )

    if f.has_at_symbol:
        add(
            "url.at_symbol_in_authority",
            "Link contains an '@' before the hostname",
            (
                "Everything before an '@' in a URL is treated as credentials and "
                "ignored by the browser. This hides the real destination: "
                "'http://sbi.co.in@evil.tk' goes to evil.tk, not to the bank."
            ),
            Severity.HIGH,
            20.0,
            "url_structure",
            source=EvidenceSource.PARSER,
        )

    if f.has_embedded_url:
        add(
            "url.embedded_url",
            "Another full URL is embedded in this link",
            (
                "A second http(s) address appears inside the link. This is the "
                "shape of an open-redirect or a cloaked destination, where the "
                "visible domain forwards you somewhere else."
            ),
            Severity.MEDIUM,
            14.0,
            "url_structure",
            source=EvidenceSource.PARSER,
        )

    if f.is_shortener:
        add(
            "url.shortener",
            "Shortened link hides its destination",
            (
                f"'{f.registered_domain}' is a URL shortener, so the real "
                "destination cannot be assessed from the link alone. SCAMX does "
                "not follow redirects, so this is a limitation of the analysis "
                "rather than evidence of wrongdoing."
            ),
            Severity.MEDIUM,
            10.0,
            "url_hosting",
            source=EvidenceSource.PARSER,
            matches=(f.registered_domain,),
        )

    if f.has_explicit_port:
        add(
            "url.explicit_port",
            "Link specifies a non-standard port",
            (
                "The URL names an explicit port. Consumer-facing services almost "
                "always run on the default ports, so this often indicates ad-hoc "
                "hosting."
            ),
            Severity.LOW,
            6.0,
            "url_hosting",
            source=EvidenceSource.PARSER,
        )

    # --- Keyword patterns ---
    if f.keyword_in_subdomain:
        add(
            "url.keyword_in_subdomain",
            "Trust words placed in the subdomain",
            (
                "Words like 'secure', 'login' or 'verify' appear in the "
                f"subdomain '{f.subdomain}'. Anyone can put any word there - the "
                f"part that actually identifies the owner is '{f.registered_domain}'."
            ),
            Severity.MEDIUM,
            14.0,
            "url_structure",
            source=EvidenceSource.PARSER,
            matches=(f.subdomain,),
        )

    if f.num_suspicious_keywords >= 3:
        add(
            "url.suspicious_keyword_cluster",
            f"{f.num_suspicious_keywords} credential/payment words in the URL",
            (
                "The URL contains "
                f"{', '.join(repr(k) for k in f.matched_keywords[:6])}. A cluster of "
                "account- and payment-related words is characteristic of "
                "credential-harvesting pages."
            ),
            Severity.MEDIUM,
            12.0,
            "url_structure",
            matches=f.matched_keywords[:6],
        )

    if f.suspicious_tld:
        add(
            "url.suspicious_tld",
            f"Top-level domain '.{f.suffix}' is heavily abused",
            (
                f"'.{f.suffix}' appears in abuse reporting far out of proportion "
                "to its size, usually because registration is free or anonymous. "
                "Legitimate sites do use these domains, so this is a weak signal "
                "on its own."
            ),
            Severity.LOW,
            7.0,
            "url_hosting",
            kind=EvidenceKind.INFERENCE,
            matches=(f.suffix,),
        )

    # --- Structural oddities ---
    if f.num_subdomains >= 4:
        add(
            "url.deep_subdomain_nesting",
            f"{f.num_subdomains} levels of subdomain",
            (
                "Deeply nested subdomains are used to push the real domain out of "
                "view in a mobile address bar, which only shows the beginning of "
                "the hostname."
            ),
            Severity.MEDIUM,
            11.0,
            "url_structure",
            source=EvidenceSource.PARSER,
        )

    if f.host_entropy > 4.0 and not f.has_ip_host:
        add(
            "url.high_entropy_host",
            "Hostname looks machine-generated",
            (
                f"The hostname's character entropy is {f.host_entropy:.2f} bits, "
                "typical of randomly generated names used for throwaway "
                "infrastructure rather than a name chosen to be remembered."
            ),
            Severity.LOW,
            8.0,
            "url_hosting",
            kind=EvidenceKind.INFERENCE,
            matches=(f"entropy={f.host_entropy}",),
        )

    if f.num_encoded_chars >= 4:
        add(
            "url.heavy_encoding",
            f"{f.num_encoded_chars} percent-encoded characters",
            (
                "Extensive percent-encoding obscures what the URL actually says "
                "and is often used to slip keyword filters."
            ),
            Severity.LOW,
            7.0,
            "url_structure",
            source=EvidenceSource.PARSER,
        )

    if f.has_long_hex_run:
        add(
            "url.long_token",
            "Long random token in the path or query",
            (
                "A long hexadecimal string appears in the URL. These are often "
                "per-victim tracking identifiers, used to tie a click back to the "
                "address the link was sent to."
            ),
            Severity.LOW,
            6.0,
            "url_structure",
            source=EvidenceSource.PARSER,
        )

    if f.url_length > 120 and f.num_path_segments >= 5:
        add(
            "url.excessive_complexity",
            "Unusually long and deeply nested URL",
            (
                f"The URL is {f.url_length} characters across "
                f"{f.num_path_segments} path segments. Complexity on this scale is "
                "used to bury the hostname and to look official at a glance."
            ),
            Severity.LOW,
            7.0,
            "url_structure",
            source=EvidenceSource.PARSER,
        )

    # --- Scheme: context only, deliberately weightless ---
    if not f.has_https:
        add(
            "url.no_https",
            "Link does not use HTTPS",
            (
                "Traffic to this address is unencrypted and can be read or "
                "altered in transit. Note that HTTPS would not make the site "
                "trustworthy either - certificates are free and most phishing "
                "sites have one - so SCAMX treats the scheme as context and "
                "assigns it no risk weight."
            ),
            Severity.INFO,
            0.0,
            "context",
            source=EvidenceSource.PARSER,
        )

    return out

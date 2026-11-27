"""Passive domain analysis: brand impersonation, homoglyphs, structure.

"DNA" here means the structural fingerprint of a domain name itself. Nothing in
this module touches the network, so every finding is a property of the string
and of our local brand reference - never a claim about what the site contains.

Observations vs inferences are kept strictly separate: `BrandMatch.kind` says
whether we *saw* a brand token in the host or merely measured string similarity.
"""
from __future__ import annotations

import functools
import json
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

_DATA_DIR = Path(__file__).parent / "data"

# Unicode characters that render近-identically to ASCII in common fonts. Used to
# fold a hostname down to its visual skeleton before comparing against brands.
HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g", "ν": "v",
    "м": "m", "т": "t", "в": "b", "к": "k", "н": "h",
    # Greek
    "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ρ": "p", "τ": "t",
    "υ": "u", "χ": "x", "ν": "v", "μ": "m", "ѵ": "v",
    # Latin lookalikes / fullwidth
    "ı": "i", "ɩ": "l", "ʟ": "l", "ɑ": "a", "ɛ": "e", "ᴏ": "o", "ѡ": "w",
    "０": "0", "１": "1", "ａ": "a", "ｂ": "b", "ｃ": "c", "ｏ": "o",
}

# Digit/letter substitutions typical of typosquatting (not Unicode tricks).
LEET_MAP: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
}


@dataclass(slots=True)
class Brand:
    name: str
    keywords: tuple[str, ...]
    domains: tuple[str, ...]
    sector: str = ""
    region: str = ""


@dataclass(slots=True)
class BrandMatch:
    """A link between an untrusted host and a known brand.

    kind:
      - ``token``      the brand keyword literally appears in the hostname
      - ``similarity`` the registered domain is a near-miss of a brand domain
    """

    brand: str
    kind: str
    similarity: float
    matched_on: str
    detail: str


@dataclass(slots=True)
class DomainDna:
    host: str = ""
    registered_domain: str = ""
    suffix: str = ""
    subdomain: str = ""

    # --- Observed facts ---
    is_allowlisted: bool = False
    allowlisted_brand: str | None = None
    is_punycode: bool = False
    decoded_host: str | None = None
    has_non_ascii: bool = False
    mixed_scripts: tuple[str, ...] = ()
    homoglyph_folded: str | None = None

    # --- Inferred indicators ---
    brand_matches: tuple[BrandMatch, ...] = ()
    # Brand token present in host but the registered domain is NOT the brand's
    # own domain. The single strongest passive impersonation signal we have.
    impersonation_suspected: bool = False
    impersonated_brand: str | None = None

    notes: list[str] = field(default_factory=list)


@functools.lru_cache(maxsize=1)
def load_brands() -> tuple[Brand, ...]:
    """Load the brand reference from JSON (cached for process lifetime)."""
    path = _DATA_DIR / "brands.json"
    if not path.exists():
        return ()
    raw = json.loads(path.read_text(encoding="utf-8"))
    out: list[Brand] = []
    for entry in raw.get("brands", []):
        out.append(
            Brand(
                name=entry["name"],
                keywords=tuple(k.lower() for k in entry.get("keywords", [])),
                domains=tuple(d.lower() for d in entry.get("domains", [])),
                sector=entry.get("sector", ""),
                region=entry.get("region", ""),
            )
        )
    return tuple(out)


@functools.lru_cache(maxsize=1)
def allowlisted_domains() -> dict[str, str]:
    """Map of legitimate registered domain -> brand name."""
    mapping: dict[str, str] = {}
    for brand in load_brands():
        for dom in brand.domains:
            # Store the registrable form so `accounts.google.com` allowlists
            # `google.com` rather than only the exact FQDN.
            mapping[dom] = brand.name
            parts = dom.split(".")
            if len(parts) > 2:
                mapping[".".join(parts[-2:])] = brand.name
    return mapping


def fold_homoglyphs(text: str) -> str:
    """Reduce a string to its visual ASCII skeleton.

    Applies NFKC normalisation, then the homoglyph and leet maps. This is what
    lets us see that `раypal.com` (Cyrillic р/а) and `payp4l.com` both collapse
    onto `paypal.com`.
    """
    normalized = unicodedata.normalize("NFKC", text).lower()
    folded = "".join(HOMOGLYPH_MAP.get(ch, ch) for ch in normalized)
    return "".join(LEET_MAP.get(ch, ch) for ch in folded)


def detect_scripts(text: str) -> tuple[str, ...]:
    """Return the distinct Unicode script families present in `text`.

    More than one script in a single hostname label is the classic IDN
    homograph setup, so we surface it as an observation.
    """
    scripts: set[str] = set()
    for ch in text:
        if not ch.isalpha():
            continue
        try:
            name = unicodedata.name(ch)
        except ValueError:
            continue
        family = name.split(" ")[0]
        # Normalise the handful of families we care about.
        if family in {"LATIN", "CYRILLIC", "GREEK", "ARMENIAN", "HEBREW", "ARABIC"}:
            scripts.add(family)
        else:
            scripts.add("OTHER")
    return tuple(sorted(scripts))


def edit_distance(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (with transpositions).

    Transpositions matter here: `gogole.com` is one keystroke from
    `google.com`, and plain Levenshtein would score it as two edits.
    """
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)

    prev_prev: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur[j] = min(
                prev[j] + 1,          # deletion
                cur[j - 1] + 1,       # insertion
                prev[j - 1] + cost,   # substitution
            )
            if (
                i > 1
                and j > 1
                and ca == b[j - 2]
                and a[i - 2] == cb
            ):
                cur[j] = min(cur[j], prev_prev[j - 2] + cost)  # transposition
        prev_prev, prev = prev, cur
    return prev[len(b)]


def similarity(a: str, b: str) -> float:
    """Normalised similarity in [0, 1] derived from edit distance."""
    if not a and not b:
        return 1.0
    longest = max(len(a), len(b))
    return round(1.0 - (edit_distance(a, b) / longest), 4) if longest else 0.0


# A near-miss must be *close* but not identical. 0.80 catches `faceboook.com`
# and `hdfcbamk.com` while leaving genuinely different names alone.
SIMILARITY_THRESHOLD = 0.80


def analyze_domain(
    host: str,
    registered_domain: str,
    suffix: str = "",
    subdomain: str = "",
    decoded_host: str | None = None,
) -> DomainDna:
    """Analyse a hostname against the brand reference.

    Takes already-parsed components (from `url_features.extract_features`) so
    that parsing happens exactly once per scan.
    """
    dna = DomainDna(
        host=host,
        registered_domain=registered_domain,
        suffix=suffix,
        subdomain=subdomain,
    )
    if not host:
        return dna

    allowlist = allowlisted_domains()

    # --- Observation: is this a known-legitimate domain? ---
    if registered_domain in allowlist:
        dna.is_allowlisted = True
        dna.allowlisted_brand = allowlist[registered_domain]

    # --- Observation: encoding and script composition ---
    dna.is_punycode = "xn--" in host
    display_host = decoded_host or host
    dna.decoded_host = display_host if display_host != host else None
    dna.has_non_ascii = any(ord(ch) > 127 for ch in display_host)

    scripts = detect_scripts(display_host)
    if len(scripts) > 1:
        dna.mixed_scripts = scripts
        dna.notes.append(
            "Hostname mixes multiple Unicode script families, which is how "
            "visually identical lookalike domains are built."
        )

    folded = fold_homoglyphs(display_host)
    if folded != display_host.lower():
        dna.homoglyph_folded = folded

    # An allowlisted domain needs no impersonation analysis against itself.
    if dna.is_allowlisted:
        return dna

    matches: list[BrandMatch] = []
    folded_host = fold_homoglyphs(display_host)
    folded_regdom = fold_homoglyphs(registered_domain)
    # Compare brand names against the label only, excluding the public suffix,
    # so `.com` vs `.co.in` does not dominate the distance.
    regdom_label = folded_regdom.split(".")[0] if folded_regdom else ""

    for brand in load_brands():
        # (a) Token observation: brand keyword literally present in the host.
        for kw in brand.keywords:
            if kw in folded_host:
                where = (
                    "subdomain"
                    if kw in fold_homoglyphs(subdomain)
                    else "domain"
                    if kw in regdom_label
                    else "hostname"
                )
                matches.append(
                    BrandMatch(
                        brand=brand.name,
                        kind="token",
                        similarity=1.0,
                        matched_on=kw,
                        detail=(
                            f"The brand token '{kw}' appears in the {where}, but the "
                            f"registered domain is '{registered_domain}', which is not "
                            f"an official {brand.name} domain."
                        ),
                    )
                )
                break

        # (b) Similarity inference: near-miss of an official domain label.
        for dom in brand.domains:
            brand_label = fold_homoglyphs(dom).split(".")[0]
            if not brand_label or not regdom_label:
                continue
            if regdom_label == brand_label:
                continue  # same label, different suffix - caught by token pass
            score = similarity(regdom_label, brand_label)
            if score >= SIMILARITY_THRESHOLD:
                matches.append(
                    BrandMatch(
                        brand=brand.name,
                        kind="similarity",
                        similarity=score,
                        matched_on=dom,
                        detail=(
                            f"'{registered_domain}' is {int(score * 100)}% similar to the "
                            f"official domain '{dom}' after normalising lookalike "
                            f"characters - consistent with a typosquat."
                        ),
                    )
                )
                break

    # Keep the strongest match per brand, strongest first.
    best: dict[str, BrandMatch] = {}
    for m in matches:
        cur = best.get(m.brand)
        if cur is None or m.similarity > cur.similarity or (
            m.kind == "token" and cur.kind == "similarity"
        ):
            best[m.brand] = m
    ordered = sorted(
        best.values(), key=lambda m: (m.kind != "token", -m.similarity)
    )
    dna.brand_matches = tuple(ordered)

    if ordered:
        dna.impersonation_suspected = True
        dna.impersonated_brand = ordered[0].brand

    return dna

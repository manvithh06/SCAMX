"""Dataset acquisition for SCAMX model training.

Every dataset used to train a shipped model is downloaded by this script from a
public source. Nothing here is synthetic, and no file is modified on the way in
- preprocessing happens later, in `ml/preprocessing`, so the raw inputs stay
auditable.

Usage:
    python ml/scripts/download_datasets.py            # fetch everything missing
    python ml/scripts/download_datasets.py --force     # re-download
    python ml/scripts/download_datasets.py --only url_labeled

Sources, licences and caveats are documented in `docs/DATASETS.md`.
"""
from __future__ import annotations

import argparse
import sys
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

RAW_DIR = Path(__file__).resolve().parents[1] / "datasets" / "raw"


@dataclass(frozen=True)
class Source:
    key: str
    url: str
    filename: str
    description: str
    # Member to extract when the download is a zip archive.
    unzip_member: str | None = None


SOURCES: tuple[Source, ...] = (
    Source(
        key="url_labeled",
        url=(
            "https://raw.githubusercontent.com/incertum/cyber-matrix-ai/master/"
            "Malicious-URL-Detection-Deep-Learning/data/url_data_mega_deep_learning.csv"
        ),
        filename="url_labeled_mega.csv",
        description=(
            "194,798 URLs labelled benign/malicious, class-balanced. Both classes "
            "contain full paths, which is why it is usable without introducing a "
            "'has a path => malicious' artefact. URLs carry no scheme."
        ),
    ),
    Source(
        key="sms_spam",
        url="https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        filename="SMSSpamCollection",
        unzip_member="SMSSpamCollection",
        description=(
            "UCI SMS Spam Collection: 5,574 English SMS labelled ham/spam. "
            "Collected ~2011, predominantly UK/Singapore sources."
        ),
    ),
    Source(
        key="phishing_hosts",
        url=(
            "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/"
            "master/phishing-links-ACTIVE.txt"
        ),
        filename="phishing-links-ACTIVE.txt",
        description=(
            "Currently-active phishing URLs, refreshed continuously. Used only as "
            "an independent host-level generalisation check, never for training."
        ),
    ),
    Source(
        key="top_domains",
        url="https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip",
        filename="top-1m.csv",
        unzip_member="top-1m.csv",
        description=(
            "Cisco Umbrella top 1M domains by DNS query volume. Popularity is not "
            "proof of safety; used as the benign side of the host-level check and "
            "as a sanity corpus, never as a safety allowlist."
        ),
    ),
)

SOURCE_BY_KEY = {s.key: s for s in SOURCES}


def _download(source: Source, force: bool) -> bool:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    target = RAW_DIR / source.filename
    if target.exists() and not force:
        size_mb = target.stat().st_size / 1_048_576
        print(f"  [skip]  {source.filename} already present ({size_mb:.1f} MiB)")
        return True

    print(f"  [get ]  {source.key}: {source.url}")
    try:
        if source.unzip_member:
            archive = RAW_DIR / f"{source.key}.zip"
            urllib.request.urlretrieve(source.url, archive)  # noqa: S310
            with zipfile.ZipFile(archive) as zf:
                names = zf.namelist()
                member = next(
                    (n for n in names if n.endswith(source.unzip_member)), None
                )
                if member is None:
                    print(f"  [FAIL]  {source.unzip_member!r} not in archive: {names}")
                    return False
                with zf.open(member) as src, target.open("wb") as dst:
                    dst.write(src.read())
            archive.unlink(missing_ok=True)
        else:
            urllib.request.urlretrieve(source.url, target)  # noqa: S310
    except Exception as exc:  # noqa: BLE001 - report and continue to next source
        print(f"  [FAIL]  {source.key}: {exc}")
        return False

    size_mb = target.stat().st_size / 1_048_576
    print(f"  [ok  ]  {source.filename} ({size_mb:.1f} MiB)")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--force", action="store_true", help="re-download existing files")
    parser.add_argument(
        "--only",
        action="append",
        choices=sorted(SOURCE_BY_KEY),
        help="fetch only the named source (repeatable)",
    )
    args = parser.parse_args(argv)

    selected = [SOURCE_BY_KEY[k] for k in args.only] if args.only else list(SOURCES)

    print(f"Downloading {len(selected)} dataset(s) into {RAW_DIR}\n")
    results = {s.key: _download(s, args.force) for s in selected}

    failed = [k for k, ok in results.items() if not ok]
    print()
    if failed:
        print(f"FAILED: {', '.join(failed)}")
        print("Training falls back to heuristic-only mode for affected models.")
        return 1
    print("All requested datasets are available.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

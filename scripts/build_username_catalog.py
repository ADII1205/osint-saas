"""Build Tracepoint's username catalog from Maigret's MIT-licensed database.

Usage:
    python scripts/build_username_catalog.py /path/to/maigret/data.json

Maigret ships 10k+ site definitions. Checking every one per scan is not
practical, so this keeps the sites that have a traffic rank and a reliable
presence check (HTTP status or an explicit "not found" string). The result is
a compact catalog of ~1,000 high-traffic sites.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

ADULT_TAGS = {"adult", "erotic", "nsfw", "porn", "xxx"}
SKIP_NAME_PARTS = ("(archived)", "nitter")
# Search-result pages always answer 200 and echo the handle back, so they look
# like a profile even when the account does not exist. Keep real profile URLs.
SEARCH_URL_PARTS = (
    "/search",
    "search.php",
    "search?",
    "?q=",
    "query=",
    "keywords=",
    "searchname",
    "matrix.to",
)


def usable(name: str, row: dict) -> bool:
    url = str(row.get("url") or "")
    if "{username}" not in url or not url.startswith(("http://", "https://")):
        return False
    if any(part in name.lower() for part in SKIP_NAME_PARTS):
        return False
    if any(part in url.lower() for part in SEARCH_URL_PARTS):
        return False
    tags = {str(tag).lower() for tag in row.get("tags") or []}
    if tags & ADULT_TAGS:
        return False
    check = row.get("checkType")
    if check == "status_code":
        return True
    if check == "message":
        return any(str(item).strip() for item in row.get("absenceStrs") or [])
    return False


def build(source: Path) -> dict:
    payload = json.loads(source.read_text(encoding="utf-8"))
    rows = []
    for name, row in (payload.get("sites") or {}).items():
        if not isinstance(row, dict):
            continue
        rank = row.get("alexaRank")
        if not isinstance(rank, int) or rank <= 0:
            continue
        if not usable(name, row):
            continue
        rows.append((rank, name, row))

    rows.sort(key=lambda item: item[0])

    sites = []
    seen_urls = set()
    for rank, name, row in rows:
        url = str(row["url"]).strip()
        if url in seen_urls:
            continue
        seen_urls.add(url)

        check = row.get("checkType")
        site = {
            "name": name,
            "url": url,
            "category": str((row.get("tags") or ["general"])[0]),
            "rank": rank,
        }
        if check == "message":
            absences = [
                str(item).strip() for item in row.get("absenceStrs") or [] if str(item).strip()
            ]
            site["not_found_texts"] = absences
            site["not_found_status"] = 0
        else:
            site["not_found_status"] = 404
        sites.append(site)

    return {
        "source": "Maigret (https://github.com/soxoj/maigret), MIT License",
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d"),
        "count": len(sites),
        "sites": sites,
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path, help="Maigret data.json")
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("app/data/username_sites.json"),
    )
    args = parser.parse_args()

    catalog = build(args.source)
    args.out.write_text(
        json.dumps(catalog, indent=1, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"wrote {catalog['count']} sites to {args.out}")


if __name__ == "__main__":
    main()

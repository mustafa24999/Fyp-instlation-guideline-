r"""
Build ThreatSift's built-in whitelist: backend/threatsift/data/genuine_sites.txt

    .venv\Scripts\python tools\build_genuine_sites.py <top-1m.csv from Tranco> <Tranco list ID> <list date>

Source: the Tranco ranking of the most-visited websites, made for security research
(Le Pochat et al., 2019, "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation",
NDSS 2019; https://tranco-list.eu). Download "top-1m.csv.zip" there; each list has a permanent ID to cite.

Which sites are taken (fixed rules, no hand-picking):
  1. the 1,000 highest-ranked websites in the world;
  2. plus every Malaysian website in the top 100,000 whose ending is .com.my, .gov.my, .edu.my, .org.my
     or .net.my (these endings need a Malaysian registration; a bare ".my" name can be bought by anyone).
Then two kinds are removed, because a whitelist must not cover places where ANYONE can publish a page:
  * website-hosting names from the Public Suffix List's private section (blogspot.com, web.app, github.io ...),
    where every customer gets their own sub-site;
  * link shorteners (bit.ly ...), which hide the real destination.

The app only reads the finished text file. It never downloads anything.
"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

import tldextract

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from threatsift.url_analysis import URL_SHORTENERS  # noqa: E402

OUT = ROOT / "backend" / "threatsift" / "data" / "genuine_sites.txt"
TOP_WORLD = 1000
TOP_FOR_MALAYSIA = 100_000
MALAYSIAN_ENDINGS = (".com.my", ".gov.my", ".edu.my", ".org.my", ".net.my")

# The bundled Public Suffix List, including its private section (hosting providers). No internet is used.
_WITH_HOSTING = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


# Every ending in the private section, e.g. "blogspot.com", "s3.amazonaws.com", "blob.core.windows.net".
_ALL_ENDINGS = set(_WITH_HOSTING._get_tld_extractor().tlds(include_psl_private_domains=True))
_PUBLIC_ENDINGS = set(_WITH_HOSTING._get_tld_extractor().tlds(include_psl_private_domains=False))
_HOSTING_ENDINGS = _ALL_ENDINGS - _PUBLIC_ENDINGS


def is_hosting_name(domain: str) -> bool:
    """True when the name is a hosting ending itself (blogspot.com, web.app) or contains one
    (amazonaws.com contains s3.amazonaws.com): customers can publish their own pages under it."""
    return any(ending == domain or ending.endswith("." + domain) for ending in _HOSTING_ENDINGS)


def choose(rows: list[tuple[int, str]]) -> tuple[list[str], dict]:
    world = [d for rank, d in rows if rank <= TOP_WORLD]
    malaysia = [d for rank, d in rows if rank <= TOP_FOR_MALAYSIA and d.endswith(MALAYSIAN_ENDINGS)]
    picked = sorted(set(world) | set(malaysia))
    hosting = [d for d in picked if is_hosting_name(d)]
    shorteners = [d for d in picked if d in URL_SHORTENERS]
    kept = [d for d in picked if d not in hosting and d not in shorteners]
    counts = {"top_world": len(world), "malaysian": len(malaysia), "removed_hosting": len(hosting),
              "removed_shorteners": len(shorteners), "kept": len(kept)}
    return kept, counts


def main(csv_path: str, list_id: str, list_date: str) -> None:
    with open(csv_path, newline="", encoding="utf-8") as fh:
        rows = [(int(rank), domain.strip().lower()) for rank, domain in csv.reader(fh)]
    kept, counts = choose(rows)
    header = [
        "# ThreatSift built-in whitelist: well-known genuine websites. Made by tools/build_genuine_sites.py;",
        "# do not edit by hand (run the script again with a newer Tranco list instead).",
        f"# Source: Tranco list {list_id} of {list_date}, https://tranco-list.eu/list/{list_id}",
        f"# Rules: top {TOP_WORLD:,} worldwide ({counts['top_world']:,}) + Malaysian sites ending "
        f"{' '.join(MALAYSIAN_ENDINGS)} in the top {TOP_FOR_MALAYSIA:,} ({counts['malaysian']:,});",
        f"# removed {counts['removed_hosting']} website-hosting names and {counts['removed_shorteners']} link "
        f"shorteners. Sites kept: {counts['kept']:,}.",
    ]
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text("\n".join(header + kept) + "\n", encoding="utf-8", newline="\n")
    print("\n".join(header))
    print(f"Written {OUT}")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2], sys.argv[3])

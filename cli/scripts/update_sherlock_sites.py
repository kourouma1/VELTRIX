"""Maintainer tool: replace the bundled Sherlock site list by the one of a given commit.

    uv run python scripts/update_sherlock_sites.py COMMIT          # show what would change
    uv run python scripts/update_sherlock_sites.py COMMIT --write  # then write it

The file is downloaded from that exact commit (never from a moving branch), read with the same
validation as the CLI, and compared with the current list. Nothing is written without --write.
Review the differences before committing: the rules are data written by others.
"""

import argparse
import hashlib
import json
import re
import sys
from datetime import UTC, datetime

import httpx

from veltrix_cli.plugins.builtin import sites

RAW = "https://raw.githubusercontent.com/sherlock-project/sherlock/{commit}/{path}"
PATH = "sherlock_project/resources/data.json"
MAX_BYTES = 5_000_000


def download(commit: str) -> bytes:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("give the full 40-character commit hash, not a branch or a tag")
    with httpx.Client(timeout=30, follow_redirects=False) as client:
        response = client.get(RAW.format(commit=commit, path=PATH))
    if response.status_code != 200 or len(response.content) > MAX_BYTES:
        raise SystemExit(f"download failed: HTTP {response.status_code}, {len(response.content)} bytes")
    return response.content


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("commit")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw = download(args.commit)
    new = sites.parse(raw, commit=args.commit)
    old = sites.bundled()
    old_names = {r.name for r in old.rules}
    new_names = {r.name for r in new.rules}
    changed = sorted(r.name for r in new.rules if r.name in old_names and r not in old.rules)
    print(f"current: {len(old.rules)} rules at {old.commit[:7]}; new: {len(new.rules)} rules at {args.commit[:7]}")
    print(f"set aside in the new list: {new.skipped}")
    print(f"added ({len(new_names - old_names)}): {', '.join(sorted(new_names - old_names))}")
    print(f"removed ({len(old_names - new_names)}): {', '.join(sorted(old_names - new_names))}")
    print(f"changed ({len(changed)}): {', '.join(changed)}")
    if not args.write:
        print("nothing written (add --write)")
        return 0
    (sites.DATA / "data.json").write_bytes(raw)
    source = json.loads((sites.DATA / "SOURCE.json").read_text(encoding="utf-8"))
    source |= {
        "commit": args.commit,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "retrieved": datetime.now(UTC).date().isoformat(),
    }
    (sites.DATA / "SOURCE.json").write_text(json.dumps(source, indent=2) + "\n", encoding="utf-8")
    print("written; also check that the LICENSE of the project is unchanged, then bump sites.ENGINE if needed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

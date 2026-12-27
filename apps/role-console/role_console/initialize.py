"""One-time bootstrap. Run on the service host before enabling the console."""

import argparse
import hashlib
import os
from pathlib import Path

from .app import load_roster
from .mirror import Mirror


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    initial = parser.add_mutually_exclusive_group(required=True)
    initial.add_argument("--empty", action="store_true", help="New deployment only")
    initial.add_argument("--import-v1", type=Path, help="Current signed roles.jws")
    parser.add_argument("--sha256", help="Pinned current file digest required for import")
    options = parser.parse_args()
    roster = load_roster()
    seed = None
    if options.import_v1:
        seed = options.import_v1.read_bytes()
        if hashlib.sha256(seed).hexdigest() != options.sha256:
            parser.error("Check the active document and supply its SHA-256 digest")
    if url := os.getenv("ROLE_MIRROR_URL"):
        mirror = Mirror(url, roster.key)
        try:
            if mirror.read() != seed:
                parser.error("The mirror differs from the requested starting point")
        finally:
            mirror.close()
    roster.initialize(seed)
    print("Initialized roster revision", roster.snapshot()["revision"])


if __name__ == "__main__":
    main()

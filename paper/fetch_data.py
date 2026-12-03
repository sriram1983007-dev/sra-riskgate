"""Download the published files the paper's instruments read, into paper/data/ (not committed), and check
each one against the SHA-256 pinned in paper/data_manifest.json.

    python paper/fetch_data.py

Every file is public on the Hugging Face Hub. The pinned hashes are the ones recorded in the provenance of
paper/results/*.json when the results were computed, so a re-run reads exactly the same bytes. If a dataset
changes upstream, the download is refused instead of silently producing different numbers.
"""
import hashlib
import json
import sys
from pathlib import Path

from huggingface_hub import hf_hub_download

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPOS = {"sra-bench-results", "sra-stablecoin-risk-bench", "sra-real-world-poisoning"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    pins = json.loads((HERE / "data_manifest.json").read_text())["files"]
    bad = []
    for rel, want in pins.items():
        repo, _, name = rel.removeprefix("paper/data/").partition("/")
        if repo not in REPOS:
            sys.exit(f"unexpected input {rel}")
        local = Path(hf_hub_download(f"sriram1983007/{repo}", name, repo_type="dataset",
                                     local_dir=HERE / "data" / repo))
        got = sha256(local)
        status = "ok" if got == want else "CHANGED"
        print(f"{status:7} {rel}")
        if got != want:
            bad.append((rel, want, got))
    for rel, want, got in bad:
        print(f"\n{rel}\n  pinned   {want}\n  download {got}", file=sys.stderr)
    if bad:
        print(f"\n{len(bad)} file(s) differ from the pinned versions; the published numbers were not computed "
              "from them.", file=sys.stderr)
        return 1
    print(f"\nall {len(pins)} inputs match their pinned SHA-256")
    return 0


if __name__ == "__main__":
    sys.exit(main())

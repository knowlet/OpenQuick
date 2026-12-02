#!/usr/bin/env bash
# Run the same local acceptance used in CI against the Cargo-reported executables.
set -euo pipefail
artifacts=$(mktemp -d)
trap 'rm -rf -- "$artifacts"' EXIT

find_executable() {
    python3 - "$1" "$2" "$3" <<'PYCODE'
import json
import sys
from pathlib import Path

manifest, name, kind = sys.argv[1:]
with Path(manifest).open() as stream:
    rows = map(json.loads, stream)
    matches = {
        row["executable"] for row in rows
        if row.get("reason") == "compiler-artifact"
        and row["target"]["name"] == name
        and kind in row["target"]["kind"]
        and row.get("executable")
    }
if len(matches) != 1:
    raise SystemExit(f"expected exactly one Cargo executable for {kind} {name}, got {len(matches)}")
print(matches.pop())
PYCODE
}

cargo build --workspace --release --locked --offline --message-format=json > "$artifacts/build.jsonl"
cli_binary=$(find_executable "$artifacts/build.jsonl" openquick bin)
cargo test -p openquick --test offline_control_plane --no-run --locked --offline --message-format=json > "$artifacts/test.jsonl"
e2e_binary=$(find_executable "$artifacts/test.jsonl" offline_control_plane test)
# These are deliberately last: caller-supplied argv cannot replace the
# exact executables reported by Cargo.
python3 scripts/verify_offline.py "$@" --binary "$cli_binary" --e2e-binary "$e2e_binary"

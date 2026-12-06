#!/bin/bash
# Export the local host modifications into patches/ so the integration is
# reproducible without committing anything to the host repositories.
#
#   scripts/export-host-patches.sh [host-root]
#
# host-root defaults to the parent directory of this repository and must
# contain the deepseek-harness, dsh-superagent-prototype and rakazo checkouts.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
hosts="${1:-$(dirname "$root")}"
out="$root/patches"
mkdir -p "$out"

secret_pattern='sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|BEGIN [A-Z ]*PRIVATE KEY'

export_repo() {
  local name="$1" repo="$hosts/$1" file="$out/$1.patch"
  shift
  local tracked=() added=() mode=tracked arg
  for arg in "$@"; do
    if [ "$arg" = "--new" ]; then mode=added; continue; fi
    if [ "$mode" = tracked ]; then tracked+=("$arg"); else added+=("$arg"); fi
  done

  : > "$file"
  if [ ${#tracked[@]} -gt 0 ]; then
    git -C "$repo" diff HEAD -- "${tracked[@]}" >> "$file"
  fi
  if [ ${#added[@]} -gt 0 ]; then
    # Intent-to-add makes untracked files show up in `git diff`; the index is restored afterwards.
    git -C "$repo" add -N -- "${added[@]}"
    git -C "$repo" diff HEAD -- "${added[@]}" >> "$file"
    git -C "$repo" reset -q -- "${added[@]}"
  fi

  if [ ! -s "$file" ]; then
    echo "warning: $name produced an empty patch" >&2
  fi
  if grep -InE "$secret_pattern" "$file" > /dev/null; then
    rm -f "$file"
    echo "error: $name.patch looks like it contains a secret; nothing written" >&2
    exit 1
  fi
  echo "wrote $file ($(wc -l < "$file" | tr -d ' ') lines)"
}

# dsh: gate in front of the sandbox provider and the file tools.
export_repo deepseek-harness \
  packages/shell/bash-sandbox/src/index.ts \
  --new packages/shell/bash-sandbox/src/cc-gate.ts \
  packages/fs/fs-sandbox/src/index.ts \
  --new packages/fs/fs-sandbox/src/cc-fs-gate.ts

# superagent: worker runs with workspace-write; test-only self trigger.
export_repo dsh-superagent-prototype \
  src/app/sessions.ts \
  src/sources/github-trigger.ts \
  src/sources/github.ts

# Rakazo: gate wraps the sandbox provider.
export_repo rakazo \
  packages/adapters/src/sandbox-factory.ts \
  --new packages/adapters/src/cc-gate.ts

#!/usr/bin/env bash
# Mutation probe for the cluster forwarding guarantees (fleetr-api#12).
#
# On a temporary copy of the repo (never the working tree) apply each mutation below to
# src/cluster.rs in turn and require `cargo test --test cluster` to FAIL. Exits 0 only if
# every mutation is caught; otherwise prints which ones survived. A `sed` pattern that no
# longer matches is an error, so the probe cannot rot into a no-op.
set -euo pipefail
cd "$(dirname "$0")/.."
src=$PWD
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/repo"
tar --exclude=./target --exclude=./.git -cf - . | tar -xf - -C "$tmp/repo"
cp src/cluster.rs "$tmp/cluster.rs.orig"
# Share one build directory across the mutations; it lives in the temp dir, not in $src.
export CARGO_TARGET_DIR="$tmp/target"
cd "$tmp/repo"

names=(
  "a: finish_reads completes a read without waiting for applied"
  "b: applied_as always returns None"
  "c: absorb treats every result as ours (term check ignored)"
)
seds=(
  's#p\.index\.is_some_and(|i| i <= applied)#p.index.is_some()#'
  's#\(fn applied_as(&self, w: &Write) -> Option<Revision> {\)#\1 return None;#'
  's#let ours = p\.term == self\.replica\.node()\.term();#let ours = true;#'
)

survived=()
for i in "${!seds[@]}"; do
  cp "$tmp/cluster.rs.orig" src/cluster.rs
  sed -i -e "${seds[$i]}" src/cluster.rs
  if cmp -s "$tmp/cluster.rs.orig" src/cluster.rs; then
    echo "probe error: sed pattern for mutation ${names[$i]} no longer matches src/cluster.rs" >&2
    exit 2
  fi
  if cargo test --test cluster >"$tmp/out.$i" 2>&1; then
    echo "SURVIVED: ${names[$i]}"
    survived+=("${names[$i]}")
  else
    # A mutation that does not even compile would "fail" for the wrong reason.
    if grep -q 'could not compile' "$tmp/out.$i"; then
      echo "probe error: mutation ${names[$i]} does not compile" >&2
      grep -E '^error' -A5 "$tmp/out.$i" | head -20 >&2
      exit 2
    fi
    echo "caught:   ${names[$i]}"
  fi
done

if [ "${#survived[@]}" -gt 0 ]; then
  echo "${#survived[@]} mutation(s) survived" >&2
  exit 1
fi
echo "all ${#seds[@]} mutations caught"

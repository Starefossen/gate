#!/usr/bin/env bash
# Runs the cluster-changing mise tasks against a stub kubectl and a scratch
# copy of the config, with HOME and XDG in scratch. Never reaches a cluster.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
mise=$(command -v mise)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin" "$tmp/home" "$tmp/gate"
cp -R "$repo/.mise.toml" "$repo/config" "$repo/scripts" "$tmp/gate/"
cat >"$tmp/bin/kubectl" <<'STUB'
#!/bin/sh
echo "$KUBECONFIG $*" >>"$STUB_LOG"
if [ "$1 $2" = "config view" ]; then
  printf '%s' "$STUB_SERVER"
  exit "${STUB_RC:-0}"
elif [ "$*" = "apply -f -" ]; then
  cat >/dev/null
fi
STUB
chmod +x "$tmp/bin/kubectl"

in_scratch() {
  env -i PATH="$tmp/bin:/usr/bin:/bin" HOME="$tmp/home" \
    XDG_CONFIG_HOME="$tmp/home/config" XDG_DATA_HOME="$tmp/home/data" \
    XDG_STATE_HOME="$tmp/home/state" XDG_CACHE_HOME="$tmp/home/cache" \
    MISE_TRUSTED_CONFIG_PATHS="$tmp" MISE_DISABLE_TOOLS=zig MISE_OFFLINE=1 \
    MISE_SYSTEM_DIR="$tmp/home/system" MISE_CEILING_PATHS="$tmp" \
    KUBECONFIG=/inherited/other.conf \
    STUB_LOG="$tmp/log" STUB_SERVER="${server:-}" STUB_RC="${rc:-0}" \
    "$mise" -C "$tmp/gate" "$@"
}

fail() {
  echo "FAIL: $1" >&2
  cat "$tmp/out" "$tmp/log" >&2 || true
  exit 1
}

# Without this, a kubectl earlier on mise's PATH would reach a real cluster.
[ "$(in_scratch exec -- sh -c 'command -v kubectl')" = "$tmp/bin/kubectl" ] || {
  echo "FAIL: the stub kubectl is not first on PATH" >&2
  exit 1
}

for server in https://other.example:443 https://192.168.40.10:6443.evil.example ""; do
  for task in deploy delete redeploy full-deploy "--skip-deps deploy" "-c deploy" "-c delete" "-c redeploy" "-c full-deploy"; do
    : >"$tmp/log"
    # shellcheck disable=SC2086
    if in_scratch run $task >"$tmp/out" 2>&1; then
      fail "$task accepted API server '$server'"
    fi
    grep -q "Refusing: kubectl points at" "$tmp/out" || fail "$task failed for another reason"
    if grep -qv " config view " "$tmp/log"; then
      fail "$task called kubectl after refusing '$server'"
    fi
  done
done

server=https://192.168.40.10:6443
: >"$tmp/log"
if rc=1 in_scratch run deploy >"$tmp/out" 2>&1 || grep -qv " config view " "$tmp/log"; then
  fail "deploy went on after kubectl failed"
fi
: >"$tmp/log"
in_scratch run deploy >"$tmp/out" 2>&1 || fail "deploy refused the home cluster"
grep -q "^$tmp/home/.kube/home.conf apply -f -$" "$tmp/log" || fail "deploy did not apply with the home kubeconfig"

echo "deploy guard ok"

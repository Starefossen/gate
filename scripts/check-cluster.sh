#!/bin/sh
# Fails unless kubectl points at the home cluster. The tasks call it in their own
# body: mise can skip `depends` (--skip-deps) or run on after one fails (-c).
want="https://192.168.40.10:6443"
got=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}') || got=""
if [ "$got" != "$want" ]; then
  echo "Refusing: kubectl points at '${got:-no cluster}', not $want (KUBECONFIG=$KUBECONFIG)" >&2
  exit 1
fi

#!/bin/sh
set -eu
umask 077
cd "$(dirname "$0")"
case "${1:-demo}" in
  demo) make build >&2; exec ./dist/aof-embed -demo -listen "${AOF_ADDR:-127.0.0.1:8791}" ;;
  linux)
    : "${2:?Pass your public origin, e.g. https://www.example.org}"
    make build >&2
    cat dist/snippet.html >&2
    exec ./dist/aof-embed -origin "$2" -listen "${AOF_ADDR:-127.0.0.1:8791}"
    ;;
  cloudflare|plan|deploy)
    mode=$1
    if [ "$mode" = cloudflare ]; then mode=dev; fi
    npm ci --ignore-scripts --no-fund --no-audit
    node scripts/tag.mjs
    exec node scripts/worker.mjs "$mode" "${2:-}"
    ;;
  *) echo "Use demo, linux <origin>, cloudflare, plan <host> or deploy <host>" >&2; exit 2 ;;
esac

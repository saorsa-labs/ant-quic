#!/usr/bin/env bash
set -euo pipefail

quiet=0
if [ "${1:-}" = "-qq" ]; then
  quiet=1
  shift
fi

if [ "$#" -eq 0 ]; then
  echo "usage: $0 [-qq] <package>..." >&2
  exit 2
fi

sleep_seconds="${APT_RETRY_SLEEP_SECONDS:-5}"
rc=0
for attempt in 1 2 3; do
  if [ "$quiet" -eq 1 ]; then
    if sudo apt-get update -o Acquire::Retries=3 -qq && sudo apt-get install -y -o Acquire::Retries=3 -qq "$@"; then
      exit 0
    else
      rc=$?
    fi
  else
    if sudo apt-get update -o Acquire::Retries=3 && sudo apt-get install -y -o Acquire::Retries=3 "$@"; then
      exit 0
    else
      rc=$?
    fi
  fi

  if [ "$attempt" -lt 3 ]; then
    delay=$((attempt * sleep_seconds))
    echo "apt-get attempt ${attempt}/3 failed (exit ${rc}); retrying in ${delay}s..." >&2
    sleep "$delay"
  fi
done

if [ "$rc" -eq 0 ]; then
  rc=1
fi
exit "$rc"

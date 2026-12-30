#!/bin/sh
# Replaces the clone with a brand new copy. The real project is not touched.
#
#   ./reset-clone.sh        reset once
#   ./reset-clone.sh 1440   reset now, then every 1440 minutes (daily)
#
# If the clone has its own database, reset both:
#   CLONE_SERVICES="clone clone-db" ./reset-clone.sh
set -eu
cd "$(dirname "$0")"

case "${1:-0}" in
  *[!0-9]*) echo "usage: $0 [minutes]" >&2; exit 2 ;;
esac

reset() {
  # shellcheck disable=SC2086  # several service names are allowed
  docker compose up -d --no-deps --force-recreate --renew-anon-volumes \
    ${CLONE_SERVICES:-clone}
  echo "$(date): clone reset"
}

reset
while [ "${1:-0}" -gt 0 ]; do
  sleep $(($1 * 60))
  reset || echo "$(date): reset failed, will try again" >&2
done

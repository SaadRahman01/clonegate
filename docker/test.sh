#!/bin/sh
# End-to-end test of the Docker demo. Removes the demo's containers afterwards.
set -eu
cd "$(dirname "$0")/.."
trap 'docker compose down -v >/dev/null 2>&1' EXIT
URL=http://127.0.0.1:8080/notes

status() { curl -s -o /dev/null -w '%{http_code}' --max-time 25 "$@" || true; }
expect() {
  if [ "$2" = "$3" ]; then echo "ok    $1"
  else echo "FAIL  $1: expected '$2', got '$3'"; docker compose logs; exit 1; fi
}
ask_app() {  # ask_app SERVICE OWNER: read notes from an app directly
  docker compose exec -T "$1" python3 -c "import urllib.request as u
print(u.urlopen('http://127.0.0.1:9000/notes?owner=$2').read().decode())"
}

docker compose up --build -d
for _ in 1 2 3 4 5 6 7 8 9 10; do
  [ "$(status "$URL?owner=ali")" = 200 ] && break
  sleep 1
done
expect "normal request passes" 200 "$(status "$URL?owner=ali")"
expect "data theft is blocked" 403 "$(status "$URL?owner=x%27%20OR%20%271%27=%271")"
expect "crash is blocked" 403 "$(status "$URL?owner=%27")"

reach='import socket,sys
try: socket.create_connection((sys.argv[1], int(sys.argv[2])), 3); print("reached")
except OSError: print("no")'
real_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(docker compose ps -q real)")
expect "clone can't reach real" no "$(docker compose exec -T clone python3 -c "$reach" "$real_ip" 9000)"
expect "clone can't reach internet" no "$(docker compose exec -T clone python3 -c "$reach" 1.1.1.1 443)"

expect "saving a note works" 201 "$(status -d '{"owner":"sara","text":"hi"}' "$URL")"
expect "note is on the clone" '["hi"]' "$(ask_app clone sara)"
./reset-clone.sh
expect "request right after reset works" 200 "$(status "$URL?owner=ali")"
expect "reset wiped the clone" '[]' "$(ask_app clone sara)"
expect "real project kept its data" '["hi"]' "$(ask_app real sara)"

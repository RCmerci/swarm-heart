#!/bin/sh
set -eu
check_google() {
  result=$(curl -qfsSL --max-time 20 --proto '=https' --proto-redir '=https' \
    -o /dev/null -w '%{http_code} %{ssl_verify_result} %{url_effective} %{remote_ip}' \
    "$@" https://google.com/)
  printf '%s\n' "$result"
  case "$result" in
    '200 0 https://www.google.com/'*|'200 0 https://google.com/'*) ;;
    *) exit 1 ;;
  esac
}
printf 'System path: '
check_google --noproxy '*'
if [ -n "${CLASH_PORT:-}" ]; then
  printf 'Clash HTTP proxy: '
  check_google --noproxy '' --proxy "http://127.0.0.1:$CLASH_PORT"
fi

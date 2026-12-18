#!/bin/sh
set -eu
umask 077
dir="$HOME/.swarm-heart/tailscale"
label=org.swarm-heart.tailscale
domain="gui/$(id -u)"
plist="$HOME/Library/LaunchAgents/$label.plist"
test -x /opt/homebrew/bin/tailscaled
case "${1:-}" in
  host) test -x /usr/bin/sandbox-exec ;;
  client) ;;
  *) echo "Usage: $0 host|client" >&2; exit 2 ;;
esac
test "$HOME" = "/Users/$(id -un)"
mkdir -p "$dir" "$HOME/Library/LaunchAgents"
chmod 700 "$dir"
touch "$dir/daemon.log"
chmod 600 "$dir/daemon.log"
sed "s/ACCOUNT/$(id -un)/g" "$(dirname "$0")/tailscale.plist" > "$dir/agent.plist"
if [ "$1" = host ]; then
  # Userspace networking sends unhandled tailnet ports to loopback.
  profile=$(awk 'BEGIN {
    print "(version 1)(allow default)(deny network-outbound (remote ip \"localhost:*\"))"
    print "(allow network-outbound (remote tcp \"localhost:22\") (remote tcp \"localhost:8444\")"
    for (port = 2201; port <= 2299; port++)
      printf "(remote tcp \"localhost:%d\")\n", port
    print ")"
  }')
  /usr/bin/sandbox-exec -p "$profile" /usr/bin/true
  plutil -insert ProgramArguments.0 -string "$profile" "$dir/agent.plist"
  plutil -insert ProgramArguments.0 -string '-p' "$dir/agent.plist"
  plutil -insert ProgramArguments.0 -string /usr/bin/sandbox-exec "$dir/agent.plist"
else
  plutil -insert ProgramArguments.1 -string '--socks5-server=127.0.0.1:14957' "$dir/agent.plist"
fi
plutil -lint "$dir/agent.plist"
if ! cmp -s "$dir/agent.plist" "$plist"; then
  if launchctl print "$domain/$label" >/dev/null 2>&1; then
    launchctl bootout "$domain/$label"
    retries=10
    while launchctl print "$domain/$label" >/dev/null 2>&1; do
      [ "$retries" -gt 0 ] || exit 1
      sleep 1
      retries=$((retries - 1))
    done
  fi
  install -m 600 "$dir/agent.plist" "$plist"
fi
if ! launchctl print "$domain/$label" >/dev/null 2>&1; then
  launchctl bootstrap "$domain" "$plist"
fi

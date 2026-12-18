set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for key in user host; do
    ssh-keygen -q -t ed25519 -N '' -f "$work/$key"
done
seal=../../deploy/guest-seal
if sh "$seal" "$1" "$work/user" "$work/host.pub" "$work/bad.tar"; then exit 1; fi
if sh "$seal" "$1" "$work/user.pub" "$work/user.pub" "$work/bad.tar"; then exit 1; fi
sh "$seal" "$1" "$work/user.pub" "$work/host.pub" "$work/image.tar"
cd "$work"
tar xf image.tar
[ "$(tar tf image.tar | sort)" = 'bin/swarm-guest
guest-bootstrap.plist
guest-install
guest-sshd.conf
host_ca.pub
user_ca.pub' ]
sh guest-install check
if grep -Eiq '^[[:space:]]*AuthorizedPrincipalsCommand[[:space:]=]' guest-sshd.conf; then exit 1; fi
/usr/sbin/sshd -G -f "$PWD/guest-sshd.conf" > effective
for line in 'allowusers lume' 'permitrootlogin no' 'authorizedprincipalsfile none' \
    'authorizedprincipalscommand none' 'passwordauthentication no' 'kbdinteractiveauthentication no' \
    'authorizedkeysfile .ssh/swarm_authorized_keys' \
    'pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519'; do
    grep -Fxq "$line" effective
done
if sh guest-install policy --root /; then exit 1; fi
cp guest-sshd.conf original
for setting in 'AllowUsers root' 'PermitRootLogin yes' 'AuthorizedKeysFile .ssh/authorized_keys' \
    'AuthorizedPrincipalsCommand none' 'AuthorizedPrincipalsFile /tmp/principals' 'PasswordAuthentication yes'; do
    cp original guest-sshd.conf
    printf '%s\n' "$setting" >> guest-sshd.conf
    if sh guest-install check; then exit 1; fi
done
cp original guest-sshd.conf
if [ "$(id -u)" != 0 ]; then
    cd -P .
    volume="$PWD/Data volume"
    state="$volume/private/etc/swarm"
    config="$volume/private/etc/ssh/sshd_config"
    binary="$volume/usr/local/bin/swarm-guest"
    mkdir -p "$state" "$(dirname "$config")" "$(dirname "$binary")"
    cp user_ca.pub host_ca.pub "$state/"
    touch "$state/mode-unbound"
    printf 'previous binary\n' > "$binary"
    sed -e 's/^AuthorizedKeysFile .*/AuthorizedKeysFile none/' \
        -e '/^PubkeyAcceptedAlgorithms /s/,ssh-ed25519$//' original > previous-config
    cp previous-config "$config"
    /usr/sbin/sshd -G -f "$config" > previous
    sed -e 's/$(id -u)/0/g' -e 's|/Volumes/\*|"$PWD/Data volume"|' \
        -e '/stat -f %d/d' -e "s/= 0:/= $(id -u):/g" -e "s/= 0 ] \&\&/= $(id -u) ] \&\&/g" guest-install > fixture
    cp effective "$state/sshd.expected"
    if sh fixture policy --root "$volume"; then exit 1; fi
    cp previous "$state/sshd.expected"
    grep -v '^AllowUsers ' previous-config > "$config"
    if sh fixture policy --root "$volume"; then exit 1; fi
    cp previous-config "$config"
    mkdir -p "$volume/Users/lume/.ssh"
    touch "$volume/Users/lume/.ssh/swarm_authorized_keys"
    if sh fixture policy --root "$volume"; then exit 1; fi
    rm "$volume/Users/lume/.ssh/swarm_authorized_keys"
    sh fixture policy --root "$volume"
    cmp original "$config"
    cmp effective "$state/sshd.expected"
    [ "$(cat "$binary")" = 'previous binary' ]
    sh fixture rollback --root "$volume"
    cmp previous-config "$config"
    cmp previous "$state/sshd.expected"
    [ "$(cat "$binary")" = 'previous binary' ]
fi
cp user host_ca.pub
if sh guest-install check; then exit 1; fi

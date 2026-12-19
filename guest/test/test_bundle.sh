set -eu
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
ssh-keygen -q -t ed25519 -C "Host management" -N '' -f "$work/identity"
seal=../../deploy/guest-seal
if sh "$seal" "$1" "$work/identity" "$work/bad.tar"; then exit 1; fi
cat "$work/identity.pub" "$work/identity.pub" > "$work/multiple.pub"
if sh "$seal" "$1" "$work/multiple.pub" "$work/bad.tar"; then exit 1; fi
sh "$seal" "$1" "$work/identity.pub" "$work/image.tar"
if sh "$seal" "$1" "$work/identity.pub" "$work/image.tar"; then exit 1; fi
cd "$work"
ssh-keygen -y -f identity | awk '{print $1, $2}' > expected.pub
tar xf image.tar
[ "$(tar tf image.tar | sort)" = 'bin/swarm-guest
guest-bootstrap.plist
guest-install
guest-sshd.conf
identity.pub' ]
cmp expected.pub identity.pub
sh guest-install check
/usr/sbin/sshd -G -f "$PWD/guest-sshd.conf" > effective
for line in 'allowusers lume' 'permitrootlogin no' 'authenticationmethods publickey' \
    'passwordauthentication no' 'kbdinteractiveauthentication no' 'disableforwarding yes' \
    'authorizedkeysfile /private/etc/ssh/swarm_management.pub .ssh/authorized_keys' \
    'hostkey /private/etc/swarm/host_ed25519' 'hostkeyalgorithms ssh-ed25519' \
    'pubkeyacceptedalgorithms ssh-ed25519'; do
    grep -Fxq "$line" effective
done
cp guest-sshd.conf original
for setting in 'AllowUsers root' 'PermitRootLogin yes' 'AuthorizedKeysFile .ssh/authorized_keys' \
    'AuthorizedPrincipalsCommand none' 'PasswordAuthentication yes' 'HostKeyAlgorithms ssh-rsa' \
    'PubkeyAcceptedAlgorithms ssh-rsa'; do
    key=${setting%% *}
    grep -v "^$key " original > guest-sshd.conf
    printf '%s\n' "$setting" >> guest-sshd.conf
    if sh guest-install check; then exit 1; fi
done
sed 's|^AuthorizedKeysFile .*|AuthorizedKeysFile .ssh/authorized_keys /private/etc/ssh/swarm_management.pub|' original > guest-sshd.conf
if sh guest-install check; then exit 1; fi
cp original guest-sshd.conf
cp identity identity.pub
if sh guest-install check; then exit 1; fi
cat expected.pub expected.pub > identity.pub
if sh guest-install check; then exit 1; fi

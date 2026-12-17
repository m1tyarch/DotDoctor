#!/bin/sh
# Turn the Arch image into a distribution that is Arch plus its own repositories,
# for distributions that publish no container image: their repositories, signing
# keys and the default tools DotDoctor meets there (AUR helper, mirror ranking).
# Runs only while building a disposable test image.
set -eu

# Install a distribution's keyring package fetched over HTTPS from its official
# source. It is the trust anchor, so pacman installs it as a local file; every
# package after it is verified with the keys it adds.
keyring() {
    curl -sfL --retry 3 -o /tmp/keyring.pkg.tar.zst "$1"
    pacman -U --noconfirm /tmp/keyring.pkg.tar.zst
    rm /tmp/keyring.pkg.tar.zst
}

case "${1:-}" in
"")
    ;;
endeavouros)
    repo=https://raw.githubusercontent.com/endeavouros-team/repo/master/endeavouros/x86_64
    index=https://github.com/endeavouros-team/repo/tree/master/endeavouros/x86_64
    latest() { curl -sfL "$index" | grep -oE "$1-[0-9][^\"]*-any\.pkg\.tar\.zst" | sort -V | tail -1; }
    keyring "$repo/$(latest endeavouros-keyring)"
    pacman -U --noconfirm "$repo/$(latest endeavouros-mirrorlist)"
    # The list is sorted by country; an installed system ranks it at install time.
    # Do the same: the five servers that serve the repository database fastest.
    list=/etc/pacman.d/endeavouros-mirrorlist
    grep -E '^Server = ' "$list" | sed 's/^Server = //' \
        | xargs -P 8 -I{} sh -c 'url=$(echo "$1" | sed "s|\$repo|endeavouros|; s|\$arch|x86_64|")
            t=$(curl -sf -o /dev/null --max-time 5 -w "%{time_total}" "$url/endeavouros.db") \
                && echo "$t $1"' _ {} \
        | sort -n | head -5 | sed 's/^[^ ]* /Server = /' >/tmp/ranked
    test -s /tmp/ranked && mv /tmp/ranked "$list"
    printf '\n[endeavouros]\nSigLevel = PackageRequired\nInclude = /etc/pacman.d/endeavouros-mirrorlist\n' \
        >>/etc/pacman.conf
    pacman -Sy --noconfirm --needed yay eos-rankmirrors
    ;;
garuda)
    keyring https://cdn-mirror.chaotic.cx/chaotic-aur/chaotic-keyring.pkg.tar.zst
    pacman -U --noconfirm https://cdn-mirror.chaotic.cx/chaotic-aur/chaotic-mirrorlist.pkg.tar.zst
    printf '\n[garuda]\nInclude = /etc/pacman.d/chaotic-mirrorlist\n[chaotic-aur]\nInclude = /etc/pacman.d/chaotic-mirrorlist\n' \
        >>/etc/pacman.conf
    pacman -Sy --noconfirm --needed paru garuda-update rate-mirrors
    ;;
*)
    echo "unknown flavor: $1" >&2
    exit 2
    ;;
esac
pacman -Scc --noconfirm >/dev/null

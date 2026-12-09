#!/usr/bin/env bash
# Detro installer — installs the aircrack-ng toolchain and the `Detro` command.
set -euo pipefail

INSTALL_DIR="/opt/detro"
BIN_LINK="/usr/local/bin/Detro"
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

c()  { printf '\033[38;5;48m%s\033[0m\n' "$*"; }
w()  { printf '\033[38;5;215m%s\033[0m\n' "$*"; }
e()  { printf '\033[38;5;203m%s\033[0m\n' "$*"; }

if [[ $EUID -ne 0 ]]; then
  e "run the installer with sudo:  sudo ./install.sh"; exit 1
fi

c "[*] installing wireless toolchain dependencies"
pkgs_apt="aircrack-ng hcxtools hcxdumptool reaver bully hashcat iw tshark hostapd dnsmasq mdk4 macchanger iptables ettercap-text-only dsniff tcpdump python3-scapy sslstrip"
pkgs_dnf="aircrack-ng hcxtools reaver hashcat iw wireshark-cli hostapd dnsmasq macchanger iptables ettercap dsniff tcpdump python3-scapy"
pkgs_pac="aircrack-ng hcxtools hcxdumptool reaver bully hashcat iw wireshark-cli hostapd dnsmasq mdk4 macchanger iptables ettercap dsniff tcpdump scapy"

if   command -v apt-get >/dev/null; then apt-get update && apt-get install -y $pkgs_apt || w "[!] some apt packages failed; continuing";
elif command -v dnf     >/dev/null; then dnf install -y --skip-unavailable $pkgs_dnf || w "[!] some dnf packages were already present or unavailable; continuing";
elif command -v pacman  >/dev/null; then pacman -Sy --noconfirm $pkgs_pac || w "[!] some pacman packages failed; continuing";
else w "[!] unknown package manager — install the aircrack-ng suite + hcxtools manually"; fi

w "[!] optional: karma needs hostapd-mana, beacon-flood needs mdk4."
w "    Fedora ships neither by default; install manually to enable those two modules."

c "[*] installing Detro into ${INSTALL_DIR}"
rm -rf "$INSTALL_DIR"
mkdir -p "$INSTALL_DIR"
cp -r "$SRC_DIR/detro" "$INSTALL_DIR/detro"
cp "$SRC_DIR/run.py" "$INSTALL_DIR/run.py"

c "[*] installing launcher at ${BIN_LINK}"
install -m 0755 "$SRC_DIR/bin/Detro" "$BIN_LINK"

c "[+] done. start it with:  sudo Detro"
echo
w    "    Detro is for authorized testing only. Use it only on networks you own"
w    "    or have explicit written permission to assess."

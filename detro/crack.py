"""Offline cracking phase — aircrack-ng for .cap handshakes, hashcat for PMKID.

Cracking is only as strong as the passphrase; this simply automates the
dictionary pass. No key is recovered for strong random PSKs or WPA3-SAE.
"""
import os
import re
import glob
import shutil
import subprocess

from . import ui, config
from .system import run


def crack_target(target, wordlist):
    """Try to recover the PSK from whatever loot the target produced."""
    loot = target.loot
    if loot.get("key"):          # WPS/WEP already yielded the key
        return loot["key"]
    if not wordlist:
        ui.warn(f"no wordlist given — skipping crack for {target.essid or target.bssid}")
        return None
    if not os.path.isfile(wordlist):
        ui.bad(f"wordlist not found: {wordlist}")
        return None

    if loot.get("hash"):         # PMKID / converted handshake → hashcat
        key = _hashcat(loot["hash"], wordlist)
        if key:
            return key
    if loot.get("cap"):          # handshake .cap → aircrack-ng
        key = _aircrack(loot["cap"], target.bssid, wordlist)
        if key:
            return key
        # also try converting the cap to 22000 and hashcat it
        h = _convert_to_22000(loot["cap"], target)
        if h:
            return _hashcat(h, wordlist)
    return None


def _aircrack(cap, bssid, wordlist):
    ui.action(f"aircrack-ng dictionary attack on {ui.paint(bssid, ui.C.cyan)}")
    with ui.Spinner("testing passphrases (aircrack-ng)"):
        rc, out, err = run(["aircrack-ng", "-w", wordlist, "-b", bssid, "-q", cap],
                           timeout=None)
    m = re.search(r"KEY FOUND!\s*\[\s*(.+?)\s*\]", out + err)
    if m:
        key = m.group(1)
        ui.good(f"PSK recovered: {ui.paint(key, ui.C.green)}")
        return key
    ui.bad("passphrase not in wordlist (aircrack-ng)")
    return None


def _hashcat(hashfile, wordlist):
    if shutil.which("hashcat") is None:
        ui.warn("hashcat not installed — skipping GPU crack")
        return None
    ui.action("hashcat -m 22000 dictionary attack")
    potfile = str(config.WORK_DIR / "detro.potfile")
    with ui.Spinner("cracking with hashcat (mode 22000)"):
        run(["hashcat", "-m", "22000", "--potfile-path", potfile,
             hashfile, wordlist], timeout=None)
        rc, out, _ = run(["hashcat", "-m", "22000", "--potfile-path", potfile,
                          "--show", hashfile], timeout=60)
    # cracked line format: hash:...:ESSID:PASSWORD
    for line in out.strip().splitlines():
        parts = line.split(":")
        if len(parts) >= 2:
            key = parts[-1]
            ui.good(f"PSK recovered: {ui.paint(key, ui.C.green)}")
            return key
    ui.bad("passphrase not in wordlist (hashcat)")
    return None


def _convert_to_22000(cap, target):
    if shutil.which("hcxpcapngtool") is None:
        return None
    out = str(config.WORK_DIR / f"hs_{target.bssid.replace(':','')}.22000")
    run(["hcxpcapngtool", "-o", out, cap], timeout=30)
    if os.path.exists(out) and os.path.getsize(out) > 0:
        return out
    return None

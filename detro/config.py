"""Static configuration and tunable defaults for Detro."""
import os
from pathlib import Path

HOME = Path(os.path.expanduser("~"))
# When run under sudo, write loot to the invoking user's home if possible.
_sudo_user = os.environ.get("SUDO_USER")
if _sudo_user:
    try:
        import pwd
        HOME = Path(pwd.getpwnam(_sudo_user).pw_dir)
    except Exception:
        pass

LOOT_DIR = HOME / ".detro" / "loot"
WORK_DIR = Path("/tmp/detro-work")

# External tools Detro orchestrates. (name -> human label)
REQUIRED_TOOLS = {
    "iw": "wireless config",
    "ip": "interface control",
    "airmon-ng": "monitor mode",
    "airodump-ng": "capture / scan",
    "aireplay-ng": "deauth / injection",
    "aircrack-ng": "handshake / WEP crack",
}
OPTIONAL_TOOLS = {
    "hcxdumptool": "PMKID capture",
    "hcxpcapngtool": "hash conversion (.22000)",
    "hashcat": "GPU cracking",
    "reaver": "WPS pixie-dust / PIN",
    "wash": "WPS discovery",
    "bully": "WPS (alternative)",
    "tshark": "handshake verification",
    "hostapd": "evil twin (rogue AP)",
    "dnsmasq": "evil twin (DHCP/DNS)",
    "mdk4": "beacon flood",
    "hostapd-mana": "karma / MANA",
    "macchanger": "MAC spoofing",
    "ettercap": "ARP-spoof MitM",
    "arpspoof": "ARP spoofing",
    "dnsspoof": "DNS spoofing",
    "tcpdump": "passive packet capture",
    "sslstrip": "HTTPS downgrade (MitM)",
}

# Timing / behaviour defaults (all overridable via CLI)
DEFAULTS = {
    "scan_time": 20,          # seconds to scan before showing targets
    "handshake_time": 90,     # max seconds to spend capturing a handshake
    "pmkid_time": 30,         # seconds for a PMKID attempt
    "wps_time": 180,          # max seconds for a pixie-dust attempt
    "wep_time": 300,          # max seconds for WEP IV collection
    "deauth_count": 6,        # frames per targeted deauth burst (0 = continuous is disallowed)
    "deauth_rounds": 8,       # number of bursts during handshake capture
    "min_power": -80,         # ignore APs weaker than this (dBm) in auto mode
    "eviltwin_time": 600,     # max seconds to run an evil twin
    "karma_time": 300,        # max seconds for karma / MANA
    "deauth_time": 60,        # seconds for a standalone deauth DoS
}

BANNER_COLORS = True

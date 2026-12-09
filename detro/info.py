"""Reference entries for attacks Detro does not push-button automate.

Some Wi-Fi attacks are research PoCs tied to specific tools/CVEs (Dragonblood,
FragAttacks), and two are deliberately NOT provided as working tools:
  * RF jamming — operating a jammer is illegal radio interference and needs
    special hardware; Detro will not do it.
  * fake payment pages — collecting payment details under false pretenses is
    fraud; the captive portal stays a Wi-Fi-password/login demo only.
Each entry explains the attack, points at the real tooling, and gives the fix.
"""
from . import ui

ENTRIES = {
    "dragonblood": {
        "title": "Dragonblood — WPA3-SAE side-channel / downgrade (CVE-2019-9494…)",
        "what": [
            "Side-channel (timing/cache) and downgrade flaws in early WPA3-SAE",
            "implementations that leak enough to mount an offline dictionary",
            "attack, plus resource-exhaustion DoS against the SAE handshake.",
        ],
        "tool": "reference PoCs: vanhoefm/dragonblood (dragonslayer, dragondrain, dragonforce)",
        "fix": "patch client/AP SAE implementations; disable WPA3-transition where feasible.",
        "note": "Not automated here — it is implementation-specific; use the PoCs on a lab AP.",
    },
    "fragattacks": {
        "title": "FragAttacks — frame fragmentation & aggregation flaws (CVE-2020-24586…)",
        "what": [
            "Design + implementation bugs in 802.11 fragmentation/aggregation that",
            "span WEP→WPA3 and let an attacker inject plaintext frames or exfiltrate",
            "data, sometimes without knowing the key.",
        ],
        "tool": "reference PoC: vanhoefm/fragattacks (test_fragattack.py)",
        "fix": "patch clients and APs (2021 coordinated fixes); require HTTPS/VPN.",
        "note": "Not automated here — run the author's test suite against a lab target.",
    },
    "downgrade": {
        "title": "WPA3→WPA2 Transition-Mode Downgrade",
        "what": [
            "A network in WPA2/WPA3 'transition mode' still accepts WPA2. An attacker",
            "stands up a WPA2-only twin of the SSID so a WPA3-capable client negotiates",
            "the weaker WPA2, re-exposing handshake/PMKID offline cracking.",
        ],
        "tool": "Detro can do the practical half: run  --attack eviltwin  as a WPA2-only twin.",
        "fix": "disable transition mode (WPA3-only) once clients support it; use SAE + PMF.",
        "note": "The capture/crack then proceeds exactly like the handshake/pmkid modules.",
    },
    "captive-bypass": {
        "title": "Captive-Portal / Billing Bypass",
        "what": [
            "Reaching the internet without paying by abusing a weak captive portal:",
            "• MAC cloning a paying device  • DNS tunneling out through port 53",
            "• hitting whitelisted domains/IPs (payment gateways, CDNs)  • token replay.",
        ],
        "tool": "MAC clone → use  --attack macspoof  ;  DNS tunneling → iodine/dnscat2.",
        "fix": "per-session auth bound to credentials (not MAC); block outbound 53 to "
               "non-portal resolvers; no blanket domain/IP whitelists; short tokens.",
        "note": "This is testing YOUR OWN paywall's robustness, not evading a bill you owe.",
    },
    "jamming": {
        "title": "RF Jamming (physical layer) — NOT PROVIDED",
        "what": [
            "Saturating 2.4/5/6 GHz with RF to drown out all signals in range.",
        ],
        "tool": "Detro does NOT include a jammer.",
        "fix": "spectrum monitoring / WIDS to detect interference; report jammers to authorities.",
        "note": "Operating a jammer is illegal radio interference in nearly every country and "
                "needs special hardware (SDR + amplifier). Use deauth (a targeted, protocol-level "
                "DoS that 802.11w mitigates) to demonstrate availability impact instead.",
    },
}


def show(name):
    e = ENTRIES.get(name)
    if not e:
        ui.bad(f"no reference entry for '{name}'")
        return {"type": name, "captured": False}
    ui.rule(e["title"])
    for line in e["what"]:
        ui.info(line)
    print()
    ui.action("tooling : " + e["tool"])
    print(f"    {ui.paint('mitigation', ui.C.green)}: {e['fix']}")
    ui.warn(e["note"])
    return {"type": name, "captured": False}

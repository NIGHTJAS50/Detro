"""`Detro monitor` — Kismet-style passive WIDS (wireless intrusion detection).

Purely defensive and passive: it transmits nothing. It channel-hops with
tshark, counts 802.11 management frames, and flags rogue/evil-twin APs
(one SSID on many BSSIDs), Karma responders (one BSSID claiming many SSIDs),
deauth/disassoc floods, and beacon floods. This is the capability Detro adds
on top of the offensive tools — detection, not just attack.
"""
import time
import shutil
import collections

from . import ui, config
from .system import run

CH_24 = [1, 6, 11, 2, 3, 4, 5, 7, 8, 9, 10]
CH_5 = [36, 40, 44, 48, 149, 153, 157, 161]


def _capture(mon, seconds):
    """One tshark window → list of (subtype, sa, da, bssid, ssid)."""
    rc, out, err = run(
        ["tshark", "-i", mon, "-n", "-l", "-a", f"duration:{seconds}",
         "-T", "fields", "-e", "wlan.fc.type_subtype", "-e", "wlan.sa",
         "-e", "wlan.da", "-e", "wlan.bssid", "-e", "wlan.ssid",
         "-E", "separator=|"], timeout=seconds + 10)
    rows = []
    for line in out.splitlines():
        parts = (line.split("|") + ["", "", "", "", ""])[:5]
        rows.append(tuple(parts))
    return rows


def run_monitor(rest):
    """Standalone entry: owns the adapter, enables monitor, runs the WIDS loop."""
    if shutil.which("tshark") is None:
        ui.bad("tshark not installed — monitor/WIDS unavailable (run install.sh)")
        return 1
    from .system import list_wireless_interfaces, is_root, WirelessManager
    if not is_root():
        ui.bad("monitor needs root: sudo Detro monitor")
        return 1

    iface = rest[0] if rest and not rest[0].startswith("-") else None
    duration = 0
    for a in rest:
        if a.startswith("--time="):
            try:
                duration = int(a.split("=")[1])
            except ValueError:
                pass
    band5 = "--5" in rest

    if not iface:
        names = [i["name"] for i in list_wireless_interfaces()]
        iface = names[0] if names else None
    if not iface:
        ui.bad("no wireless interface found")
        return 1

    wm = WirelessManager(); wm.register_cleanup()
    try:
        mon = wm.enable_monitor(iface)
    except RuntimeError as e:
        ui.bad(str(e)); return 1
    try:
        monitor_loop(mon, duration, band5)
    finally:
        wm.cleanup()
    return 0


def monitor_loop(mon, duration=0, band5=False):
    """WIDS core — assumes `mon` is already a monitor interface (no teardown)."""
    channels = CH_24 + (CH_5 if band5 else [])
    ssid_bssids = collections.defaultdict(set)   # ssid -> {bssid}
    bssid_ssids = collections.defaultdict(set)   # bssid -> {ssid}
    deauth = collections.Counter()               # src -> count
    beacons = collections.Counter()              # bssid -> count
    ssids_seen = set()
    live = ui.Live()
    start = time.time()
    ui.info("passive WIDS running — transmitting nothing. Ctrl-C to stop.")
    try:
        ci = 0
        while duration == 0 or time.time() - start < duration:
            ch = channels[ci % len(channels)]; ci += 1
            run(["iw", "dev", mon, "set", "channel", str(ch)])
            for sub, sa, da, bssid, ssid in _capture(mon, 3):
                if sub in ("0x0008", "0x08", "8"):          # beacon
                    if bssid:
                        beacons[bssid] += 1
                    if ssid:
                        ssid_bssids[ssid].add(bssid); ssids_seen.add(ssid)
                        bssid_ssids[bssid].add(ssid)
                elif sub in ("0x0005", "0x05", "5"):        # probe response
                    if ssid and bssid:
                        bssid_ssids[bssid].add(ssid)
                elif sub in ("0x000c", "0x0c", "12", "0x000a", "0x0a", "10"):
                    if sa:                                   # deauth / disassoc
                        deauth[sa] += 1
            live.update(_render(ch, ssid_bssids, bssid_ssids, deauth, beacons,
                                len(ssids_seen), int(time.time() - start)))
    except KeyboardInterrupt:
        ui.warn("monitor stopped by user")
    finally:
        live.stop()
    _final_report(ssid_bssids, bssid_ssids, deauth, beacons)


def _threats(ssid_bssids, bssid_ssids, deauth, beacons):
    out = []
    for ssid, bssids in ssid_bssids.items():
        if ssid and len(bssids) >= 2:
            out.append(("HIGH", "evil-twin / rogue AP",
                        f"SSID '{ssid}' on {len(bssids)} BSSIDs"))
    for bssid, ssids in bssid_ssids.items():
        real = {s for s in ssids if s}
        if len(real) >= 4:
            out.append(("HIGH", "karma / MANA responder",
                        f"{bssid} answering {len(real)} SSIDs"))
    for sa, n in deauth.items():
        if n >= 30:
            out.append(("CRIT", "deauth / disassoc flood",
                        f"{sa} sent {n} mgmt-disconnect frames"))
    total_beacon_ssids = sum(1 for s in ssid_bssids if s)
    if total_beacon_ssids >= 60:
        out.append(("MED", "beacon flood",
                    f"{total_beacon_ssids} distinct SSIDs beaconing"))
    sev_rank = {"CRIT": 0, "HIGH": 1, "MED": 2}
    return sorted(out, key=lambda t: sev_rank.get(t[0], 9))


def _render(ch, ssid_bssids, bssid_ssids, deauth, beacons, nssids, elapsed):
    threats = _threats(ssid_bssids, bssid_ssids, deauth, beacons)
    head = (f"{ui.paint('WIDS', ui.C.cyan)} ch{ch}  "
            f"{ui.paint(f'{elapsed}s', ui.C.faint)}  "
            f"{ui.paint(f'{nssids} SSIDs', ui.C.green)}  "
            f"{ui.paint(f'{len(threats)} alerts', ui.C.red if threats else ui.C.faint)}")
    tbl = ui.Table([("SEV", 4, "l"), ("THREAT", 24, "l"), ("DETAIL", 40, "l")])
    for sev, kind, detail in threats[:10]:
        col = {"CRIT": ui.C.red, "HIGH": ui.C.yellow, "MED": ui.C.cyan}[sev]
        tbl.add(ui.paint(sev, col), kind, detail)
    if not threats:
        tbl.add(ui.paint("ok", ui.C.green), "no anomalies yet", "listening…")
    return head + "\n" + tbl.render()


def _final_report(ssid_bssids, bssid_ssids, deauth, beacons):
    import os, time as _t
    threats = _threats(ssid_bssids, bssid_ssids, deauth, beacons)
    ui.rule("WIDS summary")
    if not threats:
        ui.good("no wireless attacks detected during the monitoring window")
    else:
        for sev, kind, detail in threats:
            {"CRIT": ui.bad, "HIGH": ui.warn, "MED": ui.info}[sev](
                f"[{sev}] {kind} — {detail}")
    os.makedirs(config.LOOT_DIR, exist_ok=True)
    path = config.LOOT_DIR / f"wids_{_t.strftime('%Y%m%d-%H%M%S')}.txt"
    with open(path, "w") as f:
        f.write("Detro WIDS report\n")
        for sev, kind, detail in threats:
            f.write(f"[{sev}] {kind} — {detail}\n")
    ui.info(f"WIDS report saved: {path}")

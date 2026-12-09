"""`Detro doctor` — per-module readiness self-test.

Confirms whether each attack module can actually run on this machine by
checking (1) the external tools it needs, (2) the chosen adapter's supported
interface modes (monitor / AP), and (3) — only when run as root with --live —
a real packet-injection test. Read-only by default; safe to run anytime.
"""
import os
import re
import shutil
import subprocess

from . import ui, config
from .system import run, list_wireless_interfaces, is_root

def _have_scapy():
    try:
        import scapy.all  # noqa: F401
        return True
    except Exception:
        return False

# module -> (required tools, needs_monitor, needs_injection, needs_ap)
# a tool written "a|b" means either one satisfies it.
MODULE_REQS = {
    "auto":      (["airodump-ng", "aireplay-ng", "aircrack-ng"], True, True, False),
    "handshake": (["airodump-ng", "aireplay-ng", "aircrack-ng"], True, True, False),
    "pmkid":     (["hcxdumptool", "hcxpcapngtool"],              True, True, False),
    "wps":       (["reaver"],                                    True, True, False),
    "wep":       (["airodump-ng", "aireplay-ng", "aircrack-ng"], True, True, False),
    "eviltwin":  (["hostapd", "dnsmasq", "iptables"],            False, False, True),
    "honeypot":  (["hostapd", "dnsmasq", "iptables"],            False, False, True),
    "karma":     (["hostapd-mana"],                              False, False, True),
    "deauth":    (["aireplay-ng"],                               True, True, False),
    "beacon":    (["mdk4|scapy"],                                True, True, False),
    "assocflood":(["mdk4|scapy"],                                True, True, False),
    "csa":       (["mdk4|scapy"],                                True, True, False),
    "sniff":     (["tcpdump"],                                   True, False, False),
    "mitm":      (["ettercap"],                                  False, False, False),
    "macspoof":  (["ip"],                                        False, False, False),
    "monitor":   (["tshark"],                                    True, False, False),
    "krack":       ([], False, False, False),
    "dragonblood": ([], False, False, False),
    "fragattacks": ([], False, False, False),
    "downgrade":   ([], False, False, False),
    "captive-bypass": ([], False, False, False),
    "jamming":     ([], False, False, False),
}
INFO_ONLY = {"krack", "dragonblood", "fragattacks", "downgrade",
             "captive-bypass", "jamming"}


def _tool_present(spec):
    """spec may be 'a|b'; 'scapy' means the python module."""
    for alt in spec.split("|"):
        if alt == "scapy":
            if _have_scapy():
                return True
        elif shutil.which(alt):
            return True
    return False


def _phy_for(iface):
    try:
        return "phy" + open(f"/sys/class/net/{iface}/phy80211/index").read().strip()
    except OSError:
        return None


def _supported_modes(iface):
    phy = _phy_for(iface)
    if not phy:
        return set()
    rc, out, _ = run(["iw", phy, "info"])
    modes, grab = set(), False
    for line in out.splitlines():
        if "Supported interface modes" in line:
            grab = True
            continue
        if grab:
            m = re.match(r"\s*\*\s*(\S+)", line)
            if m:
                modes.add(m.group(1))
            elif line.strip() and not line.startswith("\t\t"):
                break
    return modes


def _chipset(iface):
    drv = ""
    try:
        drv = os.path.basename(os.readlink(f"/sys/class/net/{iface}/device/driver"))
    except OSError:
        pass
    # try to name the USB chip
    rc, out, _ = run(["lsusb"])
    chip = ""
    for line in out.splitlines():
        if re.search(r"wireless|802\.11|rtl|realtek|ralink|atheros|mediatek|wlan",
                     line, re.I):
            chip = line.split(":", 2)[-1].strip()
            break
    return drv, chip


def adapter_table():
    ifaces = list_wireless_interfaces()
    tbl = ui.Table([("IFACE", 16, "l"), ("DRIVER", 12, "l"),
                    ("MONITOR", 8, "c"), ("AP", 5, "c"), ("TYPE", 9, "l")])
    caps = {}
    for it in ifaces:
        modes = _supported_modes(it["name"])
        drv, _ = _chipset(it["name"])
        has_mon = "monitor" in modes
        has_ap = "AP" in modes
        caps[it["name"]] = {"monitor": has_mon, "ap": has_ap, "driver": drv,
                            "type": it["type"]}
        tbl.add(it["name"], drv or it["driver"],
                ui.paint("yes", ui.C.green) if has_mon else ui.paint("no", ui.C.red),
                ui.paint("yes", ui.C.green) if has_ap else ui.paint("no", ui.C.red),
                it["type"])
    return tbl, caps


def pick_adapter(caps, prefer=None):
    if prefer and prefer in caps:
        return prefer
    # prefer one that supports BOTH monitor and AP, else monitor, else first
    both = [n for n, c in caps.items() if c["monitor"] and c["ap"]]
    mon = [n for n, c in caps.items() if c["monitor"]]
    if both:
        return both[0]
    if mon:
        return mon[0]
    return next(iter(caps), None)


def injection_test(mon):
    """Run aireplay-ng -9 (standard injection capability test). Needs monitor."""
    rc, out, err = run(["aireplay-ng", "-9", mon], timeout=30)
    blob = out + err
    if "Injection is working!" in blob:
        return "ok"
    if "No such" in blob or "not found" in blob:
        return "error"
    return "fail"


def module_table(caps, adapter, injection=None):
    c = caps.get(adapter, {"monitor": False, "ap": False})
    tbl = ui.Table([("MODULE", 11, "l"), ("STATUS", 9, "l"),
                    ("WHY / WHAT'S NEEDED", 46, "l")])
    summary = {"ready": 0, "degraded": 0, "blocked": 0}
    for name, (tools, need_mon, need_inj, need_ap) in MODULE_REQS.items():
        missing = [t for t in tools if not _tool_present(t)]
        status, why = None, ""
        if name in INFO_ONLY:
            status, why = ("info", "reference / how-to (no transmission)")
        elif missing:
            status, why = ("blocked", "install: " +
                           ", ".join(t.replace("|", " or ") for t in missing))
        elif need_ap and not c["ap"]:
            status, why = ("blocked", "adapter has no AP mode (need a card with AP)")
        elif need_mon and not c["monitor"]:
            status, why = ("blocked", "adapter has no monitor mode")
        elif need_inj and injection == "fail":
            status, why = ("degraded", "injection test FAILED on this adapter")
        elif need_inj and injection is None:
            status, why = ("ready?", "needs injection — run: Detro doctor --live")
        else:
            status, why = ("ready", "ok")
        color = {"ready": ui.C.green, "ready?": ui.C.cyan, "info": ui.C.mag,
                 "degraded": ui.C.yellow, "blocked": ui.C.red}[status]
        tbl.add(name, ui.paint(status, color), why)
        key = "ready" if status in ("ready", "ready?", "info") else \
              ("degraded" if status == "degraded" else "blocked")
        summary[key] += 1
    return tbl, summary


def run_doctor(rest):
    live = "--live" in rest
    rest = [a for a in rest if a != "--live"]
    want_iface = rest[0] if rest else None

    ui.rule("adapters")
    tbl, caps = adapter_table()
    print(tbl.render())
    if not caps:
        ui.bad("no wireless interfaces found")
        return 1

    adapter = pick_adapter(caps, want_iface)
    ui.info(f"evaluating modules against: {ui.paint(adapter, ui.C.cyan)} "
            f"(monitor={caps[adapter]['monitor']}, AP={caps[adapter]['ap']})")

    injection = None
    if live:
        if not is_root():
            ui.bad("--live injection test needs root: sudo Detro doctor --live")
        elif not caps[adapter]["monitor"]:
            ui.bad(f"{adapter} has no monitor mode — cannot injection-test")
        else:
            ui.action(f"enabling monitor mode on {adapter} for injection test")
            from .system import WirelessManager
            wm = WirelessManager(); wm.register_cleanup()
            try:
                mon = wm.enable_monitor(adapter)
                with ui.Spinner("running aireplay-ng injection test (-9)"):
                    injection = injection_test(mon)
                {"ok": ui.good, "fail": ui.bad, "error": ui.bad}[injection](
                    f"injection test: {injection.upper()}")
            finally:
                wm.cleanup()

    ui.rule("module readiness")
    mtbl, summary = module_table(caps, adapter, injection)
    print(mtbl.render())
    ui.info(f"{ui.paint(str(summary['ready'])+' ready', ui.C.green)}  ·  "
            f"{ui.paint(str(summary['degraded'])+' degraded', ui.C.yellow)}  ·  "
            f"{ui.paint(str(summary['blocked'])+' blocked', ui.C.red)}")
    if injection is None:
        ui.info("injection not tested — for a full check run:  sudo Detro doctor --live")
    return 0

"""Target discovery: live airodump-ng scan + CSV parsing + WPS enrichment."""
import os
import csv
import glob
import time
import signal
import subprocess
from dataclasses import dataclass, field

from . import ui, config


@dataclass
class Target:
    bssid: str
    essid: str = ""
    channel: str = ""
    power: int = -100
    encryption: str = ""   # WPA3 / WPA2 / WPA / WEP / OPN
    cipher: str = ""
    auth: str = ""
    wps: bool = False
    clients: list = field(default_factory=list)   # client MACs
    beacons: int = 0
    # results filled in later
    status: str = "pending"
    loot: dict = field(default_factory=dict)

    @property
    def enc_class(self):
        e = self.encryption.upper()
        if "WPA3" in e: return "WPA3"
        if "WPA2" in e: return "WPA2"
        if "WPA" in e: return "WPA"
        if "WEP" in e: return "WEP"
        if not e or "OPN" in e: return "OPN"
        return e

    def display_essid(self):
        return self.essid if self.essid else ui.paint("<hidden>", ui.C.faint)


def _parse_airodump_csv(path):
    aps, stations = {}, []
    try:
        with open(path, newline="", errors="ignore") as f:
            data = f.read()
    except FileNotFoundError:
        return {}, []
    # two CSV sections separated by a blank line
    chunks = data.split("\r\n\r\n")
    if len(chunks) < 2:
        chunks = data.split("\n\n")
    ap_block = chunks[0] if chunks else ""
    st_block = chunks[1] if len(chunks) > 1 else ""

    for row in csv.reader(ap_block.splitlines()):
        row = [c.strip() for c in row]
        if not row or row[0] in ("BSSID", "") or len(row) < 14:
            continue
        bssid = row[0]
        try:
            power = int(row[8]) if row[8] not in ("", "-1") else -100
        except ValueError:
            power = -100
        try:
            beacons = int(row[9])
        except (ValueError, IndexError):
            beacons = 0
        aps[bssid] = Target(
            bssid=bssid,
            channel=row[3],
            encryption=row[5],
            cipher=row[6],
            auth=row[7],
            power=power,
            beacons=beacons,
            essid=row[13],
        )

    for row in csv.reader(st_block.splitlines()):
        row = [c.strip() for c in row]
        if not row or row[0] in ("Station MAC", "") or len(row) < 6:
            continue
        sta_mac, ap_bssid = row[0], row[5]
        if ap_bssid and ap_bssid != "(not associated)":
            stations.append((ap_bssid, sta_mac))

    for ap_bssid, sta_mac in stations:
        if ap_bssid in aps and sta_mac not in aps[ap_bssid].clients:
            aps[ap_bssid].clients.append(sta_mac)
    return aps, stations


def _render_scan(aps, elapsed, duration):
    aps_sorted = sorted(aps.values(), key=lambda t: t.power, reverse=True)
    tbl = ui.Table([
        ("#", 3, "r"), ("ESSID", 24, "l"), ("BSSID", 17, "l"),
        ("CH", 3, "r"), ("PWR", 4, "r"), ("ENC", 6, "l"),
        ("WPS", 3, "c"), ("CL", 3, "r"),
    ])
    for i, t in enumerate(aps_sorted, 1):
        tbl.add(i, t.essid or "<hidden>", t.bssid, t.channel,
                t.power, t.enc_class, "✓" if t.wps else "", len(t.clients))
    header = (f"{ui.paint('scanning', ui.C.cyan)} "
              f"{ui.paint(f'{elapsed}/{duration}s', ui.C.faint)}  "
              f"{ui.paint(f'{len(aps)} APs', ui.C.green)}  "
              f"{ui.paint('Ctrl-C to stop early', ui.C.faint)}")
    return header + "\n" + tbl.render()


def _wps_scan(mon, duration=6):
    """Run wash to find WPS-enabled BSSIDs. Returns set of BSSIDs."""
    import shutil as _sh
    if _sh.which("wash") is None:
        return set()
    try:
        p = subprocess.Popen(["wash", "-i", mon],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             text=True)
        time.sleep(duration)
        p.send_signal(signal.SIGINT)
        out, _ = p.communicate(timeout=5)
    except Exception:
        return set()
    found = set()
    for line in out.splitlines():
        parts = line.split()
        if parts and ":" in parts[0] and len(parts[0]) == 17:
            found.add(parts[0].upper())
    return found


def scan(mon, duration, band="bg", channel=None):
    """Run a live scan and return a list[Target] sorted by power."""
    os.makedirs(config.WORK_DIR, exist_ok=True)
    for old in glob.glob(str(config.WORK_DIR / "scan*")):
        try: os.remove(old)
        except OSError: pass
    prefix = str(config.WORK_DIR / "scan")

    # --ignore-negative-one works around the rtl8xxxu "fixed channel -1" bug
    # that otherwise breaks channel hopping (0 APs seen) on RTL8188/8192 cards.
    cmd = ["airodump-ng", "--ignore-negative-one", "--write", prefix,
           "--output-format", "csv", "--write-interval", "1", mon]
    if channel:
        cmd[1:1] = ["-c", str(channel)]
    elif band:
        cmd[1:1] = ["--band", band]

    log = open(config.WORK_DIR / "airodump.log", "w")
    proc = subprocess.Popen(cmd, stdout=log, stderr=log,
                            preexec_fn=os.setsid)
    live = ui.Live()
    aps = {}
    start = time.time()
    try:
        while time.time() - start < duration:
            time.sleep(1)
            csvs = sorted(glob.glob(prefix + "-*.csv"))
            if csvs:
                aps, _ = _parse_airodump_csv(csvs[-1])
            live.update(_render_scan(aps, int(time.time() - start), duration))
    except KeyboardInterrupt:
        ui.warn("scan stopped early by user")
    finally:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        except Exception:
            pass
        live.stop()

    # enrich with WPS
    with ui.Spinner("probing for WPS-enabled access points"):
        wps = _wps_scan(mon)
    for b in list(aps):
        if b.upper() in wps:
            aps[b].wps = True

    return sorted(aps.values(), key=lambda t: t.power, reverse=True)

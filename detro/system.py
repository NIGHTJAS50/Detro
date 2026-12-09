"""System preflight and wireless-interface management for Detro.

Handles: root check, tool dependency discovery, listing wireless NICs,
enabling/disabling monitor mode (airmon-ng with an iw fallback), optionally
stopping interfering services, and guaranteed cleanup on exit.
"""
import os
import re
import shutil
import signal
import atexit
import subprocess
from . import ui, config


def run(cmd, timeout=None, capture=True):
    """Run a command, return (rc, stdout, stderr). cmd is a list."""
    try:
        p = subprocess.run(
            cmd,
            timeout=timeout,
            stdout=subprocess.PIPE if capture else None,
            stderr=subprocess.PIPE if capture else None,
            text=True,
        )
        return p.returncode, (p.stdout or ""), (p.stderr or "")
    except subprocess.TimeoutExpired as e:
        return 124, (e.stdout or "" if isinstance(e.stdout, str) else ""), "timeout"
    except FileNotFoundError:
        return 127, "", "not found"


def is_root():
    return os.geteuid() == 0


def check_tools():
    """Return (missing_required, present_optional, missing_optional)."""
    missing_req = [t for t in config.REQUIRED_TOOLS if shutil.which(t) is None]
    present_opt = [t for t in config.OPTIONAL_TOOLS if shutil.which(t)]
    missing_opt = [t for t in config.OPTIONAL_TOOLS if shutil.which(t) is None]
    return missing_req, present_opt, missing_opt


def list_wireless_interfaces():
    """Return list of dicts: {name, type, driver}. Uses `iw dev`."""
    rc, out, _ = run(["iw", "dev"])
    ifaces = []
    in_named = False   # True only while inside a real "Interface <name>" block
    for line in out.splitlines():
        line = line.strip()
        m = re.match(r"Interface\s+(\S+)", line)
        if m:
            ifaces.append({"name": m.group(1), "type": "?", "driver": ""})
            in_named = True
        elif line.startswith("Unnamed/non-netdev"):
            # a P2P-device / monitor wdev with no netdev — skip its 'type' line
            in_named = False
        elif line.startswith("type") and in_named and ifaces:
            ifaces[-1]["type"] = line.split()[-1]
    # attach driver via readlink of /sys
    for it in ifaces:
        drv = _driver_for(it["name"])
        it["driver"] = drv
    return ifaces


def _driver_for(iface):
    path = f"/sys/class/net/{iface}/device/driver"
    try:
        return os.path.basename(os.readlink(path))
    except Exception:
        return ""


class WirelessManager:
    """Owns the monitor interface lifecycle and restores state on exit."""

    def __init__(self):
        self.base_iface = None       # e.g. wlan0
        self.mon_iface = None        # e.g. wlan0mon or wlan0 in monitor
        self._airmon_used = False
        self._killed_services = False
        self._registered = False
        self._original_type = None
        self._added_vif = False

    def register_cleanup(self):
        if self._registered:
            return
        atexit.register(self.cleanup)
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                signal.signal(sig, self._on_signal)
            except Exception:
                pass
        self._registered = True

    def _on_signal(self, signum, frame):
        print()
        ui.warn("interrupted — restoring interface and exiting")
        self.cleanup()
        os._exit(130)

    def kill_interfering(self):
        """Stop NetworkManager/wpa_supplicant that fight monitor mode."""
        ui.action("stopping services that interfere with monitor mode")
        run(["airmon-ng", "check", "kill"], timeout=20)
        self._killed_services = True

    def _phy_of(self, iface):
        try:
            return "phy" + open(f"/sys/class/net/{iface}/phy80211/index").read().strip()
        except OSError:
            return None

    def _release_from_nm(self, iface):
        """Stop NetworkManager/rfkill from holding the card (no full kill)."""
        run(["rfkill", "unblock", "wifi"])
        run(["rfkill", "unblock", "all"])
        if shutil.which("nmcli"):
            run(["nmcli", "device", "set", iface, "managed", "no"], timeout=10)

    def enable_monitor(self, iface):
        """Put `iface` into monitor mode; return the monitor interface name."""
        self.base_iface = iface
        self._original_type = self._type_of(iface)
        ui.action(f"enabling monitor mode on {ui.paint(iface, ui.C.cyan)}")
        self._release_from_nm(iface)

        # 1) airmon-ng (handles most cards + driver quirks)
        rc, out, err = run(["airmon-ng", "start", iface], timeout=30)
        self._airmon_used = True
        mon = self._find_monitor_iface(prefer=iface)
        if mon:
            self.mon_iface = mon
            ui.good(f"monitor interface up: {ui.paint(mon, ui.C.green)}")
            return mon

        # 2) iw: switch the existing interface's type
        ui.warn("airmon-ng did not yield a monitor interface; trying iw (set type)")
        self._airmon_used = False
        err2 = err3 = ""
        run(["ip", "link", "set", iface, "down"])
        rc2, _, err2 = run(["iw", "dev", iface, "set", "type", "monitor"])
        run(["ip", "link", "set", iface, "up"])
        if self._type_of(iface) == "monitor":
            self.mon_iface = iface
            ui.good(f"monitor interface up: {ui.paint(iface, ui.C.green)}")
            return iface

        # 3) iw: add a dedicated monitor vif on the same phy (works on many
        #    Realtek cards where 'set type monitor' fails)
        phy = self._phy_of(iface)
        if phy:
            ui.warn(f"trying to add a monitor vif on {phy}")
            run(["iw", "dev", iface, "del"])
            rc3, _, err3 = run(["iw", "phy", phy, "interface", "add", "mon0",
                                "type", "monitor"])
            run(["ip", "link", "set", "mon0", "up"])
            if self._type_of("mon0") == "monitor":
                self.mon_iface = "mon0"
                self._added_vif = True
                ui.good(f"monitor interface up: {ui.paint('mon0', ui.C.green)}")
                return "mon0"

        detail = (err3 or err2 or "").strip()
        if "Operation not supported" in detail or "-95" in detail:
            diag = ("driver does not support monitor mode on this adapter "
                    "(common on RTL8188EU/rtl8xxxu) — use a card like the "
                    "Alfa AWUS036ACH (RTL8812AU) or AWUS036NHA (AR9271)")
        elif "busy" in detail.lower() or "-16" in detail:
            diag = "device busy — re-run with --kill to stop NetworkManager/wpa_supplicant"
        else:
            diag = detail or "unknown driver error"
        raise RuntimeError(f"could not enable monitor mode on {iface}: {diag}")

    def _find_monitor_iface(self, prefer=None):
        for it in list_wireless_interfaces():
            if it["type"] == "monitor":
                if prefer and (it["name"].startswith(prefer) or it["name"] == prefer):
                    return it["name"]
        for it in list_wireless_interfaces():
            if it["type"] == "monitor":
                return it["name"]
        return None

    def _type_of(self, iface):
        for it in list_wireless_interfaces():
            if it["name"] == iface:
                return it["type"]
        return None

    def set_channel(self, channel):
        if not self.mon_iface or not channel:
            return
        run(["iw", "dev", self.mon_iface, "set", "channel", str(channel)])

    def cleanup(self):
        if not self.mon_iface and not self._killed_services:
            return
        ui.action("restoring wireless interface")
        if self.mon_iface and self._added_vif:
            run(["iw", "dev", self.mon_iface, "del"])
        elif self.mon_iface and self._airmon_used:
            run(["airmon-ng", "stop", self.mon_iface], timeout=30)
        elif self.mon_iface:
            run(["ip", "link", "set", self.mon_iface, "down"])
            run(["iw", "dev", self.mon_iface, "set", "type", "managed"])
            run(["ip", "link", "set", self.mon_iface, "up"])
        # hand the card back to NetworkManager
        if self.base_iface and shutil.which("nmcli"):
            run(["nmcli", "device", "set", self.base_iface, "managed", "yes"],
                timeout=10)
        if self._killed_services:
            for svc in ("NetworkManager", "wpa_supplicant"):
                run(["systemctl", "start", svc], timeout=15)
        self.mon_iface = None
        ui.good("interface restored")

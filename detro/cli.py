"""Detro command-line orchestration and the automated audit pipeline."""
import os
import sys
import time
import argparse

from . import ui, config, system, scan, attacks, crack, report, rogue, doctor, postconn
from .version import __version__, __codename__

CONSENT_FILE = config.HOME / ".detro" / "consent"
AUTH_PHRASE = "I AM AUTHORIZED"


# ---------------------------------------------------------------- args --
def build_parser():
    p = argparse.ArgumentParser(
        prog="Detro",
        description="Automated wireless security auditing (authorized use only).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  sudo Detro                         interactive scan + pick targets
  sudo Detro -i wlan0 -w rockyou.txt scan, attack, crack with a wordlist
  sudo Detro --wps                   also try WPS pixie-dust where available
  sudo Detro --all --i-am-authorized unattended, every target in range
  sudo Detro help                    full help + the attack-module catalogue
  sudo Detro doctor                  per-module readiness check for your adapter
  sudo Detro doctor --live           same, plus a real injection test
""")
    p.add_argument("-i", "--interface", help="wireless interface (e.g. wlan0)")
    p.add_argument("-w", "--wordlist", help="wordlist for the offline crack phase")
    p.add_argument("-c", "--channel", help="lock scan to a single channel")
    p.add_argument("--band", default="bg", help="scan band: bg (2.4), a (5), abg [bg]")
    p.add_argument("--scan-time", type=int, default=config.DEFAULTS["scan_time"],
                   help="seconds to scan for targets")
    p.add_argument("--handshake-time", type=int,
                   default=config.DEFAULTS["handshake_time"])
    p.add_argument("--pmkid-time", type=int, default=config.DEFAULTS["pmkid_time"])
    p.add_argument("--wps-time", type=int, default=config.DEFAULTS["wps_time"])
    p.add_argument("--wep-time", type=int, default=config.DEFAULTS["wep_time"])
    p.add_argument("--min-power", type=int, default=config.DEFAULTS["min_power"],
                   help="ignore APs weaker than this dBm in --all mode")
    p.add_argument("--skip-pmkid", action="store_true",
                   help="go straight to handshake capture for WPA")
    p.add_argument("--wps", action="store_true",
                   help="attempt WPS pixie-dust on WPS-enabled targets")
    p.add_argument("--wps-bruteforce", action="store_true",
                   help="also allow slow WPS PIN bruteforce (noisy)")
    p.add_argument("--attack", choices=list(ATTACK_ORDER),
                   help="run one attack non-interactively instead of the menu")
    p.add_argument("--ap-interface", help="second interface for the evil-twin AP "
                   "(lets deauth run on the first at the same time)")
    p.add_argument("--honeypot-ssid", help="SSID for the honeypot module")
    p.add_argument("--lan-interface", help="connected (managed) iface for MitM/sniff")
    p.add_argument("--eviltwin-time", type=int,
                   default=config.DEFAULTS["eviltwin_time"])
    p.add_argument("--karma-time", type=int, default=config.DEFAULTS["karma_time"])
    p.add_argument("--deauth-time", type=int, default=config.DEFAULTS["deauth_time"])
    p.add_argument("--all", action="store_true",
                   help="select every discovered target (needs --i-am-authorized)")
    p.add_argument("--kill", action="store_true",
                   help="stop NetworkManager/wpa_supplicant before monitor mode")
    p.add_argument("--i-am-authorized", "--yes", dest="authorized",
                   action="store_true",
                   help="skip the interactive authorization prompt")
    p.add_argument("--list-interfaces", action="store_true",
                   help="list wireless interfaces and exit")
    p.add_argument("--version", action="version",
                   version=f"Detro {__version__} «{__codename__}»")
    return p


# ------------------------------------------------------- authorization --
def authorization_gate(args):
    notice = (
        f"{ui.paint('AUTHORIZED USE ONLY', ui.C.bold + ui.C.red)}\n"
        "Detro transmits deauthentication frames and captures traffic. Doing this\n"
        "to networks you do not own or lack written permission to test is illegal\n"
        "in most jurisdictions. Use it only on your own equipment or within the\n"
        "scope of an authorized engagement.")
    if args.authorized or CONSENT_FILE.exists():
        ui.warn("authorized-use mode — you are responsible for staying in scope")
        return True
    ui.hr()
    print(notice)
    ui.hr()
    ans = ui.prompt(f"type '{ui.paint(AUTH_PHRASE, ui.C.yellow)}' to continue")
    if (ans or "").strip().upper() != AUTH_PHRASE:
        ui.bad("authorization not confirmed — exiting")
        return False
    try:
        os.makedirs(CONSENT_FILE.parent, exist_ok=True)
        CONSENT_FILE.write_text(time.strftime("%Y-%m-%d %H:%M:%S") + "\n")
    except OSError:
        pass
    return True


# ------------------------------------------------------------ preflight --
def preflight(args):
    if not system.is_root():
        ui.bad("Detro needs root for monitor mode — run: sudo Detro")
        return False
    missing_req, present_opt, missing_opt = system.check_tools()
    if missing_req:
        ui.bad("missing required tools: " + ", ".join(missing_req))
        ui.info("install the aircrack-ng suite and re-run (see install.sh)")
        return False
    ui.good(f"required tools present · optional: "
            f"{', '.join(present_opt) if present_opt else 'none'}")
    if missing_opt:
        ui.info("optional tools absent (features auto-skip): " + ", ".join(missing_opt))
    return True


def choose_interface(args):
    ifaces = system.list_wireless_interfaces()
    if not ifaces:
        ui.bad("no wireless interfaces found")
        return None
    if args.interface:
        names = [i["name"] for i in ifaces]
        base = args.interface
        if base not in names:
            ui.bad(f"interface {base} not found. available: {', '.join(names)}")
            return None
        return base
    if len(ifaces) == 1:
        return ifaces[0]["name"]
    tbl = ui.Table([("#", 3, "r"), ("IFACE", 12, "l"),
                    ("TYPE", 10, "l"), ("DRIVER", 16, "l")])
    for n, it in enumerate(ifaces, 1):
        tbl.add(n, it["name"], it["type"], it["driver"])
    print(tbl.render())
    sel = ui.prompt("select interface number", default="1")
    try:
        return ifaces[int(sel) - 1]["name"]
    except (ValueError, IndexError):
        ui.bad("invalid selection")
        return None


# ------------------------------------------------- target selection -----
def select_targets(targets, args):
    if not targets:
        return []
    tbl = ui.Table([
        ("#", 3, "r"), ("ESSID", 24, "l"), ("BSSID", 17, "l"),
        ("CH", 3, "r"), ("PWR", 4, "r"), ("ENC", 6, "l"),
        ("WPS", 3, "c"), ("CL", 3, "r"),
    ])
    for i, t in enumerate(targets, 1):
        tbl.add(i, t.essid or "<hidden>", t.bssid, t.channel, t.power,
                t.enc_class, "✓" if t.wps else "", len(t.clients))
    print("\n" + tbl.render())

    if args.all:
        if not (args.authorized or CONSENT_FILE.exists()):
            ui.bad("--all requires --i-am-authorized")
            return []
        chosen = [t for t in targets if t.power >= args.min_power
                  and t.enc_class not in ("OPN", "WPA3")]
        ui.action(f"--all: selected {len(chosen)} attackable targets "
                  f"(≥{args.min_power} dBm)")
        return chosen

    sel = ui.prompt("targets to attack (e.g. 1,3,5  or  1-4  or  all)", default="")
    return parse_selection(sel, targets)


def parse_selection(sel, targets):
    sel = (sel or "").strip().lower()
    if not sel:
        return []
    if sel == "all":
        return list(targets)
    idx = set()
    for part in sel.replace(" ", "").split(","):
        if "-" in part:
            try:
                a, b = part.split("-")
                idx.update(range(int(a), int(b) + 1))
            except ValueError:
                continue
        elif part.isdigit():
            idx.add(int(part))
    return [targets[i - 1] for i in sorted(idx) if 1 <= i <= len(targets)]


# ------------------------------------------------- attack catalogue -----
# name, needs_target, description, category
ATTACK_MENU = [
    ("auto",      True,  "Auto: PMKID → handshake → offline crack", "Password / Key"),
    ("handshake", True,  "WPA/WPA2 4-way handshake (deauth-assisted)", "Password / Key"),
    ("pmkid",     True,  "PMKID clientless capture", "Password / Key"),
    ("wps",       True,  "WPS pixie-dust / PIN", "Password / Key"),
    ("wep",       True,  "WEP key recovery (IV + ARP replay)", "Password / Key"),
    ("eviltwin",  True,  "Evil Twin rogue AP + captive portal (phish PSK)", "Rogue AP / Phishing"),
    ("honeypot",  False, "Open 'Free WiFi' honeypot + portal", "Rogue AP / Phishing"),
    ("karma",     False, "Karma / MANA — answer any probed SSID", "Rogue AP / Phishing"),
    ("deauth",    True,  "Deauthentication (availability / DoS)", "DoS / Availability"),
    ("beacon",    False, "Beacon flood — spam fake SSIDs", "DoS / Availability"),
    ("assocflood",True,  "Auth/Assoc request flood (exhaust client table)", "DoS / Availability"),
    ("csa",       True,  "Channel-Switch-Announcement abuse", "DoS / Availability"),
    ("krack",     False, "KRACK key-reinstallation (reference)", "Protocol / Crypto"),
    ("dragonblood",False,"Dragonblood WPA3-SAE flaws (reference)", "Protocol / Crypto"),
    ("fragattacks",False,"FragAttacks fragmentation flaws (reference)", "Protocol / Crypto"),
    ("downgrade", False, "WPA3→WPA2 transition downgrade (how-to)", "Protocol / Crypto"),
    ("sniff",     False, "Passive packet capture → pcap", "Post-connection / MitM"),
    ("mitm",      False, "ARP-spoof MitM + DNS spoof (ettercap)", "Post-connection / MitM"),
    ("macspoof",  False, "MAC spoof this adapter (ACL bypass)", "Post-connection / MitM"),
    ("captive-bypass", False, "Captive-portal / billing bypass (how-to)", "Post-connection / MitM"),
    ("monitor",   False, "Passive WIDS — detect rogue APs / floods", "Recon / Defense"),
    ("jamming",   False, "RF jamming (info only — not provided)", "Recon / Defense"),
]
ATTACK_ORDER = [m[0] for m in ATTACK_MENU]
TARGETLESS = {name for name, needs, _, _ in ATTACK_MENU if not needs}
INFO_MODULES = {"dragonblood", "fragattacks", "downgrade", "captive-bypass", "jamming"}


def show_attack_menu():
    ui.rule("attack menu")
    n, last_cat = 0, None
    index = []
    for name, needs, desc, cat in ATTACK_MENU:
        n += 1; index.append(name)
        if cat != last_cat:
            print(f"  {ui.paint('— ' + cat, ui.C.faint)}")
            last_cat = cat
        tag = ui.paint(name.ljust(12), ui.C.cyan)
        scope = ui.paint("·no target", ui.C.faint) if not needs else "          "
        print(f"    {ui.paint(f'[{n:>2}]', ui.C.mag)} {tag} {scope}  "
              f"{ui.paint(desc, ui.C.grey)}")
    sel = (ui.prompt("choose an attack number (or name)", default="1") or "").strip().lower()
    if sel.isdigit() and 1 <= int(sel) <= len(index):
        return index[int(sel) - 1]
    if sel in ATTACK_ORDER:
        return sel
    ui.warn("unrecognised choice — defaulting to 'auto'")
    return "auto"


def print_attack_catalogue():
    ui.rule("attack modules")
    last_cat = None
    for name, needs, desc, cat in ATTACK_MENU:
        if cat != last_cat:
            print(f"  {ui.paint(cat, ui.C.mag)}")
            last_cat = cat
        scope = ui.paint(" (no target)", ui.C.faint) if not needs else ""
        print(f"    {ui.paint(name.ljust(13), ui.C.cyan)} {desc}{scope}")
    print()
    ui.info("run one directly:  sudo Detro --attack <name>")
    ui.info("passive detection:  sudo Detro monitor")
    ui.info("readiness check:    sudo Detro doctor")


# ------------------------------------------------- attack dispatch ------
def run_attack(name, wm, target, args, times):
    # informational / reference entries (no transmission)
    if name in INFO_MODULES:
        from . import info
        return info.show(name)
    if name == "krack":
        return attacks.krack_info(target)
    if name == "monitor":
        from . import monitor
        monitor.monitor_loop(wm.mon_iface)   # reuse the live monitor interface
        return {"type": "monitor", "captured": False}

    # target-less active / post-connection modules
    if name == "honeypot":
        return rogue.honeypot(wm, args, times)
    if name == "karma":
        return rogue.karma(wm, args, times)
    if name == "beacon":
        return rogue.beacon_flood(wm.mon_iface, args)
    if name == "macspoof":
        return attacks.mac_spoof(wm.base_iface)
    if name == "sniff":
        ch = target.channel if target else None
        return postconn.passive_sniff(wm.mon_iface, ch)
    if name == "mitm":
        return postconn.arp_mitm(args)

    if target is None:
        ui.bad(f"'{name}' needs a target but none was selected")
        return {"type": name, "captured": False}

    enc = target.enc_class
    ui.rule(f"{target.essid or target.bssid}  [{enc}, ch {target.channel}]  » {name}")
    wm.set_channel(target.channel)

    if name == "eviltwin":
        return rogue.evil_twin(wm, target, args, times)
    if name == "deauth":
        return attacks.deauth_dos(wm.mon_iface, target, times, args.deauth_time)
    if name == "assocflood":
        from . import rf
        return rf.assoc_flood(wm.mon_iface, target, args.deauth_time)
    if name == "csa":
        from . import rf
        return rf.csa_attack(wm.mon_iface, target)
    if name == "handshake":
        return attacks.capture_handshake(wm.mon_iface, target, times)
    if name == "pmkid":
        return attacks.capture_pmkid(wm.mon_iface, target, times)
    if name == "wps":
        return attacks.attack_wps(wm.mon_iface, target, times, args.wps_bruteforce)
    if name == "wep":
        return attacks.attack_wep(wm.mon_iface, target, times)

    # name == auto : choose by encryption
    if args.wps and target.wps:
        res = attacks.attack_wps(wm.mon_iface, target, times, args.wps_bruteforce)
        if res.get("captured"):
            return res
    if enc == "WEP":
        return attacks.attack_wep(wm.mon_iface, target, times)
    if enc in ("WPA", "WPA2"):
        if not args.skip_pmkid:
            res = attacks.capture_pmkid(wm.mon_iface, target, times)
            if res.get("captured"):
                return res
        return attacks.capture_handshake(wm.mon_iface, target, times)
    if enc == "WPA3":
        ui.warn("WPA3-SAE: offline PSK attacks do not apply — try 'downgrade'")
        return {"type": "wpa3", "captured": False}
    if enc == "OPN":
        ui.info("open network — try the Evil Twin / honeypot / sniff modules")
        return {"type": "open", "captured": False}
    return {"type": "unknown", "captured": False}


# ------------------------------------------------------------- main -----
def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] in ("help", "--help-all"):
        ui.banner(__version__, __codename__)
        build_parser().print_help()
        print()
        print_attack_catalogue()
        return 0
    if argv and argv[0] == "doctor":
        ui.banner(__version__, __codename__)
        return doctor.run_doctor(argv[1:])
    if argv and argv[0] in ("monitor", "detect", "wids"):
        from . import monitor as _mon
        ui.banner(__version__, __codename__)
        return _mon.run_monitor(argv[1:])
    args = build_parser().parse_args(argv)
    ui.banner(__version__, __codename__)

    if args.list_interfaces:
        for it in system.list_wireless_interfaces():
            print(f"  {it['name']:12} {it['type']:10} {it['driver']}")
        return 0

    # pure reference entries need no root, monitor mode or scan
    if args.attack in INFO_MODULES:
        from . import info
        info.show(args.attack)
        return 0

    if not preflight(args):
        return 1
    if not authorization_gate(args):
        return 1

    iface = choose_interface(args)
    if not iface:
        return 1

    wm = system.WirelessManager()
    wm.register_cleanup()
    if args.kill:
        wm.kill_interfering()
    try:
        wm.enable_monitor(iface)
    except RuntimeError as e:
        ui.bad(str(e))
        return 1

    times = {
        "handshake_time": args.handshake_time,
        "pmkid_time": args.pmkid_time,
        "wps_time": args.wps_time,
        "wep_time": args.wep_time,
        "deauth_count": config.DEFAULTS["deauth_count"],
        "deauth_rounds": config.DEFAULTS["deauth_rounds"],
        "eviltwin_time": args.eviltwin_time,
        "karma_time": args.karma_time,
    }

    # A target-less attack chosen explicitly needs no scan or SSID prompt.
    if args.attack in TARGETLESS:
        run_attack(args.attack, wm, None, args, times)
        wm.cleanup()
        return 0

    ui.rule("discovery")
    targets = scan.scan(wm.mon_iface, args.scan_time, band=args.band,
                        channel=args.channel)
    if not targets:
        ui.bad("no access points discovered")
        wm.cleanup()
        return 1
    ui.good(f"discovery complete — {len(targets)} access points")

    # --- YOU choose the SSID(s): one, several (1,3,5), a range (2-4), or all ---
    chosen = select_targets(targets, args)

    # pick the attack (flag, or interactive menu — shows Evil Twin etc.)
    attack = args.attack
    if not attack:
        if args.all:
            attack = "auto"            # unattended multi-target default
        else:
            attack = show_attack_menu()

    # target-less attacks (karma/beacon/macspoof/monitor…) run once, no SSID needed
    if attack in TARGETLESS:
        run_attack(attack, wm, chosen[0] if chosen else None, args, times)
        wm.cleanup()
        return 0

    if not chosen:
        ui.warn("no SSID selected — nothing to attack "
                "(pick one, several like 1,3,5, a range 2-4, or 'all')")
        wm.cleanup()
        return 0

    ui.rule(f"running '{attack}' on {len(chosen)} target(s)")
    for n, t in enumerate(chosen, 1):
        ui.step(n, len(chosen), f"{t.essid or t.bssid}")
        try:
            t.loot = run_attack(attack, wm, t, args, times)
        except KeyboardInterrupt:
            ui.warn("skipping to next target (Ctrl-C again to abort all)")
            try:
                time.sleep(1)
            except KeyboardInterrupt:
                break

    # crack phase
    ui.rule("offline crack phase")
    for t in chosen:
        if t.loot.get("captured") and not t.loot.get("key"):
            key = crack.crack_target(t, args.wordlist)
            if key:
                t.loot["key"] = key

    # report
    ui.rule("summary")
    print(report.summary_table(chosen))
    jpath, tpath = report.write_report(chosen)
    ui.good(f"report written: {ui.paint(tpath, ui.C.green)}")
    ui.info(f"loot directory: {config.LOOT_DIR}")

    wm.cleanup()
    return 0


if __name__ == "__main__":
    sys.exit(main())

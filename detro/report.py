"""Final results table + JSON/txt report written to the loot directory."""
import os
import json
import time

from . import ui, config


def summary_table(targets):
    tbl = ui.Table([
        ("ESSID", 22, "l"), ("BSSID", 17, "l"), ("ENC", 6, "l"),
        ("ATTACK", 10, "l"), ("RESULT", 34, "l"),
    ], title="results")
    for t in targets:
        loot = t.loot
        atk = loot.get("type", "-")
        if loot.get("key"):
            result = ui.paint("KEY: " + loot["key"], ui.C.green)
        elif loot.get("captured"):
            what = "hash" if loot.get("hash") else "handshake"
            result = ui.paint(f"{what} captured (uncracked)", ui.C.yellow)
        else:
            result = ui.paint("no result", ui.C.faint)
        tbl.add(t.essid or "<hidden>", t.bssid, t.enc_class, atk, result)
    return tbl.render()


def write_report(targets):
    os.makedirs(config.LOOT_DIR, exist_ok=True)
    ts = time.strftime("%Y%m%d-%H%M%S")
    data = []
    for t in targets:
        data.append({
            "essid": t.essid,
            "bssid": t.bssid,
            "channel": t.channel,
            "encryption": t.enc_class,
            "power": t.power,
            "wps": t.wps,
            "clients": t.clients,
            "attack": t.loot.get("type"),
            "captured": bool(t.loot.get("captured")),
            "cap": t.loot.get("cap"),
            "hash": t.loot.get("hash"),
            "key": t.loot.get("key"),
            "pin": t.loot.get("pin"),
        })
    jpath = config.LOOT_DIR / f"report_{ts}.json"
    tpath = config.LOOT_DIR / f"report_{ts}.txt"
    with open(jpath, "w") as f:
        json.dump({"generated": ts, "targets": data}, f, indent=2)
    with open(tpath, "w") as f:
        f.write(f"Detro audit report — {ts}\n")
        f.write("=" * 60 + "\n\n")
        for d in data:
            f.write(f"ESSID      : {d['essid'] or '<hidden>'}\n")
            f.write(f"BSSID      : {d['bssid']}  (ch {d['channel']}, {d['encryption']})\n")
            f.write(f"Attack     : {d['attack']}\n")
            if d["key"]:
                f.write(f"KEY        : {d['key']}\n")
            elif d["captured"]:
                f.write(f"Captured   : {d.get('cap') or d.get('hash')}\n")
            else:
                f.write("Result     : no result\n")
            if d["pin"]:
                f.write(f"WPS PIN    : {d['pin']}\n")
            f.write("-" * 40 + "\n")
    return str(jpath), str(tpath)

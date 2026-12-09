<div align="center">

# Detro

**Automated wireless security auditing — one guided tool, every common 802.11 attack, plus passive detection.**

`sudo Detro`

</div>

---

> ## ⚠️ Authorized use only
> Detro transmits deauthentication frames, stands up rogue access points, and captures wireless
> traffic. Doing any of this to networks or devices you **do not own or lack explicit written
> permission to test is illegal** in nearly every country (in Kenya, the Computer Misuse and
> Cybercrimes Act, 2018). Use Detro **only** on your own equipment or strictly within the scope of
> an authorized engagement. You are solely responsible for how you use it. The author and
> contributors accept no liability for misuse.

---

## What Detro is

Detro is a single, menu-driven orchestrator that drives the standard open-source wireless
toolchain (the aircrack-ng suite, hcxtools, reaver, hostapd/dnsmasq, ettercap, scapy) through one
clean workflow:

```
scan  →  you pick the SSID(s)  →  pick an attack from a menu  →  run  →  offline crack  →  report
```

It is written in pure Python 3 with **no pip dependencies** — it ships its own coloured terminal
UI — so it runs out of the box once the external CLI tools are present. Every "attack" is a real
invocation of a real tool; Detro is the automation, safety and UX layer on top.

### One tool instead of five

| You'd normally reach for | Detro covers it with |
|--------------------------|----------------------|
| **wifite2** (set-and-forget cracking) | `auto` / `--all` → PMKID, handshake, WPS, WEP, auto-crack |
| **airgeddon** (all-in-one menu) | the categorised attack menu over the same aircrack/hostapd/hashcat stack |
| **wifiphisher** (evil twin + portal) | `eviltwin`, `honeypot` → rogue AP + captive portal |
| **bettercap** (post-connection) | `mitm` (ARP+DNS spoof), `sniff` (pcap), `macspoof` |
| **kismet** (passive monitoring / IDS) | `monitor` → WIDS detecting rogue APs, karma, deauth & beacon floods |

Where a technique is a research PoC (KRACK, Dragonblood, FragAttacks) Detro gives an honest
reference entry pointing at the real tool rather than faking a one-click exploit.

### Two things Detro deliberately does **not** do

- **No RF jammer.** Operating a physical-layer jammer is illegal radio interference and needs
  special hardware; the `jamming` entry is information only.
- **No fake payment pages.** The captive portal is a generic, unbranded Wi-Fi-password / login
  demo. Detro will not build a page that harvests payment details — that is fraud.

---

## The attack modules

Run `sudo Detro help` to print this catalogue at any time.

### Password / Key recovery
| Module | What it does |
|--------|--------------|
| `auto` | For each target: tries clientless **PMKID**, else a deauth-assisted **4-way handshake**, then an offline dictionary crack. The wifite-style "just crack it" mode. |
| `handshake` | Captures the WPA/WPA2 EAPOL 4-way handshake (sending brief, targeted deauths to force a reconnect) for offline cracking. |
| `pmkid` | Clientless PMKID capture — reads the PMKID from a single EAPOL frame, no connected client or deauth needed. |
| `wps` | WPS **pixie-dust** (offline, seconds on weak-RNG routers) and optional online PIN brute-force (`--wps-bruteforce`). Recovers the WPA passphrase via the WPS PIN. |
| `wep` | Legacy WEP: fake-auth + **ARP replay** to gather IVs fast, then aircrack-ng PTW key recovery. |

### Rogue AP / Phishing
| Module | What it does |
|--------|--------------|
| `eviltwin` | Clones the target SSID as a stronger **open twin**, deauths clients off the real AP, serves DHCP/DNS + a captive portal that phishes the Wi-Fi password. |
| `honeypot` | Open "Free WiFi"-style lure with a chosen SSID (no cloning, no deauth) + captive portal. |
| `karma` | Karma / MANA — answers **any** SSID a nearby device probes for, so saved networks auto-join. Requires `hostapd-mana`. |

### DoS / Availability
| Module | What it does |
|--------|--------------|
| `deauth` | Targeted, **bounded** deauthentication against one chosen AP and its clients (demonstrates availability impact; 802.11w/PMF mitigates it). |
| `beacon` | Beacon flood — spams fake SSIDs to confuse scanners (via `mdk4`, or a built-in **scapy** fallback). |
| `assocflood` | Auth/assoc request flood from spoofed MACs to exhaust an AP's client table (scapy). |
| `csa` | Channel-Switch-Announcement abuse — forged beacons telling clients to move to a bogus channel (scapy). |

### Protocol / Crypto (reference entries)
| Module | What it does |
|--------|--------------|
| `krack` | KRACK key-reinstallation — explainer + pointer to `vanhoefm/krackattacks-scripts`. |
| `dragonblood` | WPA3-SAE side-channel/downgrade flaws — pointer to `vanhoefm/dragonblood`. |
| `fragattacks` | Fragmentation/aggregation flaws — pointer to `vanhoefm/fragattacks`. |
| `downgrade` | WPA3→WPA2 transition-mode downgrade — how-to (practical half runs via `eviltwin`). |

### Post-connection / MitM
| Module | What it does |
|--------|--------------|
| `sniff` | Passive packet capture in monitor mode to a `.pcap` (cleartext is readable on open networks). |
| `mitm` | ARP-spoof man-in-the-middle + DNS spoof via ettercap on a connected (managed) interface. HTTPS downgrade if `sslstrip` is present. |
| `macspoof` | Randomise/set this adapter's MAC (MAC-filter bypass, captive-portal session hijack demo). |
| `captive-bypass` | Captive-portal / billing-bypass techniques — how-to (MAC clone, DNS tunnelling, whitelist abuse). |

### Recon / Defence
| Module | What it does |
|--------|--------------|
| `monitor` | **Passive WIDS.** Transmits nothing. Channel-hops and flags evil-twin/rogue APs (one SSID on many BSSIDs), karma responders, deauth/disassoc floods and beacon floods. |
| `jamming` | RF jamming — **information only, not provided** (see above). |

---

## Installation

A wireless adapter that supports **monitor mode + packet injection** is required, and **AP mode**
too for the Evil Twin / Honeypot / Karma modules. See [Adapters](#adapters).

```bash
git clone https://github.com/NIGHTJAS50/Detro.git
cd Detro
sudo ./install.sh        # installs the toolchain + the `Detro` command
```

`install.sh` installs the external tools for Debian/Kali (`apt`), Fedora (`dnf`) and Arch
(`pacman`), copies Detro to `/opt/detro`, and places the launcher at `/usr/local/bin/Detro`.
Detro itself needs only Python 3 (standard library) and, for the scapy fallbacks, `python3-scapy`.

**Run without installing** (straight from the clone):

```bash
sudo ./bin/Detro            # identical to `sudo Detro`
# or
sudo python3 -m detro
```

### External tools Detro orchestrates
`aircrack-ng` suite · `hcxdumptool`/`hcxpcapngtool` · `hashcat` · `reaver`/`wash` ·
`hostapd` · `dnsmasq` · `iptables` · `ettercap` · `dsniff` (`arpspoof`/`dnsspoof`) ·
`tcpdump` · `tshark` · `macchanger` · `python3-scapy`. Optional: `mdk4`, `hostapd-mana`, `sslstrip`.
Missing optional tools cause only their module to degrade or skip — run `sudo Detro doctor` to see exactly what's ready.

---

## Quick start

```bash
sudo Detro                      # interactive: scan, pick SSID(s), pick an attack
sudo Detro -i wlan0 -w rockyou.txt   # fixed interface + wordlist for cracking
sudo Detro --wps                # also try WPS pixie-dust where available
sudo Detro --attack eviltwin    # jump straight to the Evil Twin module
sudo Detro --all --i-am-authorized   # unattended: auto-attack every target in range
sudo Detro monitor              # passive WIDS (defensive)
sudo Detro doctor               # per-module readiness for your adapter
sudo Detro doctor --live        # the above + a real injection test
sudo Detro help                 # full help + attack-module catalogue
```

### Choosing targets
After the scan you get a numbered table of access points. You choose which to attack:

- a single number — `3`
- several — `1,3,5`
- a range — `2-4`
- everything — `all`

Nothing is attacked without your selection, unless you pass `--all` (which also requires
`--i-am-authorized`).

### A typical run (interactive)
1. `sudo Detro` → authorisation prompt (first run) → pick your wireless interface.
2. Detro enables monitor mode and scans; a live table of APs fills in.
3. Choose SSID(s), then choose an attack from the categorised menu.
4. Detro runs the attack, then an offline crack phase if you gave `-w <wordlist>`.
5. A results table prints and a report is written to `~/.detro/loot/`.
6. Your interface is restored to managed mode on exit — including on Ctrl-C.

---

## Command-line options

| Option | Meaning |
|--------|---------|
| `-i, --interface <if>` | wireless interface to use (e.g. `wlan0`) |
| `-w, --wordlist <file>` | wordlist for the offline crack phase |
| `-c, --channel <n>` | lock the scan to one channel |
| `--band bg\|a\|abg` | scan band (2.4 / 5 / both) |
| `--scan-time <s>` | seconds to scan for targets |
| `--attack <name>` | run one module non-interactively (skips the menu) |
| `--all` | select every discovered target (needs `--i-am-authorized`) |
| `--wps` / `--wps-bruteforce` | enable WPS pixie-dust / also allow slow PIN brute-force |
| `--skip-pmkid` | go straight to handshake capture for WPA |
| `--ap-interface <if>` | second card for the Evil Twin AP (so deauth runs on the first) |
| `--honeypot-ssid <ssid>` | SSID for the honeypot module |
| `--lan-interface <if>` | connected (managed) interface for `mitm` / `sniff` |
| `--handshake-time` / `--pmkid-time` / `--wps-time` / `--wep-time` / `--deauth-time` / `--eviltwin-time` / `--karma-time` | per-module time limits (seconds) |
| `--min-power <dBm>` | ignore weaker APs in `--all` mode |
| `--kill` | stop NetworkManager/wpa_supplicant before monitor mode |
| `--i-am-authorized`, `--yes` | skip the interactive authorisation prompt |
| `--list-interfaces` | list wireless NICs and exit |

Subcommands: `Detro help`, `Detro doctor [iface] [--live]`, `Detro monitor [iface] [--5] [--time=SECONDS]`.

---

## `doctor` — know what will actually work

```bash
sudo Detro doctor          # read-only: tools + adapter monitor/AP modes, per module
sudo Detro doctor --live   # also enables monitor mode and runs an injection test
```

`doctor` reports every module as **ready / ready?(needs the live injection test) / degraded /
blocked / info**, and tells you exactly why — e.g. *"adapter has no AP mode"* or *"install:
hostapd-mana"*. Run it first on any new adapter.

---

## Output

Everything lands in `~/.detro/loot/`:

- `handshake_<essid>_<bssid>.cap`, `pmkid_<essid>_<bssid>.22000` — captured key material
- `sniff_*.pcap`, `mitm_*.pcap` — captures (open in Wireshark)
- `portal_creds.log` — credentials submitted to the captive portal
- `wids_*.txt` — passive-detection reports from `monitor`
- `report_<timestamp>.txt` / `.json` — per-run summary

---

## Adapters

`sudo Detro doctor` reports, per module, whether your adapter can run it. Three things decide this:
**monitor mode**, **packet injection**, and **AP mode** (the last only for Evil Twin / Honeypot /
Karma). Not every card does all three:

- **No AP mode → no Evil Twin / Honeypot / Karma.** (e.g. RTL8188EU on the `rtl8xxxu` driver.)
- **No / flaky injection → deauth, handshake, PMKID, WEP, beacon are unreliable.** (true of most
  internal Intel `iwlwifi` cards and the stock 8188eu driver.)

**Recommended — one adapter that runs every module (monitor + injection + AP, dual-band):**
**Alfa AWUS036ACH (RTL8812AU)** with the `aircrack-ng/rtl8812au` DKMS driver.

**Most foolproof 2.4 GHz runner-up:** **Alfa AWUS036NHA (Atheros AR9271)** — native `ath9k_htc`,
flawless injection and AP mode, no out-of-tree driver needed.

> Budget tip (incl. Kenya): a genuine **AR9271** card (Alfa AWUS036NHA, or TP-Link TL-WN722N
> **v1 only** — v2/v3 use a different, injection-poor chip) is the cheapest reliable option for
> 2.4 GHz. Prefer it over no-name "RT5370"/"RTL8188" dongles whose drivers often break injection.

---

## Troubleshooting

- **"could not enable monitor mode"** — your driver may not support it (common on RTL8188EU/`rtl8xxxu`).
  Re-run with `--kill`, or use a supported adapter. `doctor` will name the cause.
- **PMKID capture returns nothing** — `hcxdumptool` flags change between major versions; the AP may
  also simply not expose a PMKID. Check `hcxdumptool --version` and adjust `detro/attacks.py`.
- **Evil Twin / Karma "blocked"** — your adapter lacks AP mode. Use an AP-capable card.
- **Cracking never finds the key** — that's expected for strong/random passphrases and WPA3-SAE;
  Detro's crack phase is only as strong as your wordlist.

---

## How it's built

```
detro/
  cli.py        argument parsing, the attack menu, dispatch, main pipeline
  scan.py       airodump-ng scanning + CSV parsing + WPS discovery
  attacks.py    handshake, pmkid, wps, wep, deauth, mac-spoof, krack
  rogue.py      evil twin, honeypot, karma, beacon (shared hostapd/dnsmasq/portal core)
  rf.py         scapy frame modules (beacon / assoc flood / CSA)
  postconn.py   passive sniff, ARP-spoof MitM
  portal.py     captive-portal HTTP server (generic, unbranded)
  info.py       reference entries (krack/dragonblood/fragattacks/downgrade/jamming/…)
  monitor.py    passive WIDS (Kismet-style detection)
  doctor.py     per-module readiness self-test + injection test
  crack.py      aircrack-ng / hashcat offline cracking
  report.py     results table + JSON/txt report
  system.py     root/tool checks, monitor-mode lifecycle, safe teardown
  ui.py         dependency-free ANSI UI (tables, spinners, live scan view)
  config.py     paths and tunable defaults
```

---

## Author

Built and maintained by **[@NIGHTJAS50](https://github.com/NIGHTJAS50)**.

## Licence

Released under the MIT Licence — see [LICENSE](LICENSE).

## Disclaimer

Detro is provided for **education, defensive research, and authorised penetration testing** only.
Testing wireless networks without the owner's explicit permission is illegal. By using Detro you
accept full responsibility for your actions and agree that the author bears no liability for any
misuse or damage.

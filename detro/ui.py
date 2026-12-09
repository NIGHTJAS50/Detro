"""Dependency-free ANSI terminal UI toolkit for Detro.

Gives Detro its look without requiring `rich`: colored status lines, a
box-drawing table, a live-refreshing region for scans, spinners and prompts.
Honors NO_COLOR and non-TTY output (degrades to plain text).
"""
import os
import sys
import time
import shutil
import threading
import itertools
import re

_USE_COLOR = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None

# 256-color palette tuned for dark terminals
class C:
    reset = "\033[0m"; bold = "\033[1m"; dim = "\033[2m"
    green = "\033[38;5;48m"; cyan = "\033[38;5;45m"; blue = "\033[38;5;39m"
    mag = "\033[38;5;177m"; red = "\033[38;5;203m"; yellow = "\033[38;5;215m"
    grey = "\033[38;5;245m"; faint = "\033[38;5;240m"; white = "\033[38;5;255m"

def _c(s, color):
    return f"{color}{s}{C.reset}" if _USE_COLOR else str(s)

def paint(s, color):
    return _c(s, color)

def term_width(default=90):
    try:
        return max(60, shutil.get_terminal_size().columns)
    except Exception:
        return default

# ---- status lines -------------------------------------------------------
def info(msg):   print(f"{_c('[*]', C.blue)} {msg}")
def good(msg):   print(f"{_c('[+]', C.green)} {msg}")
def warn(msg):   print(f"{_c('[!]', C.yellow)} {msg}")
def bad(msg):    print(f"{_c('[-]', C.red)} {msg}")
def action(msg): print(f"{_c('[>]', C.mag)} {msg}")
def step(n, total, msg):
    print(f"{_c(f'[{n}/{total}]', C.cyan)} {_c(msg, C.white)}")

def hr(char="─"):
    print(_c(char * (term_width() - 1), C.faint))

def rule(label):
    w = term_width() - 1
    text = f"── {label} "
    print(_c(text + char_fill("─", w - len(text)), C.faint))

def char_fill(ch, n):
    return ch * max(0, n)

# ---- banner -------------------------------------------------------------
def banner(version, codename):
    art = r"""
     ____       _
    |  _ \  ___| |_ _ __ ___
    | | | |/ _ \ __| '__/ _ \     automated wireless
    | |_| |  __/ |_| | | (_) |    security auditing
    |____/ \___|\__|_|  \___/"""
    if _USE_COLOR:
        lines = art.strip("\n").split("\n")
        for ln in lines:
            print(_c(ln, C.green if "automated" not in ln and "security" not in ln else C.grey))
    else:
        print(art)
    print(f"    {_c('Detro', C.bold+C.green)} {_c('v'+version, C.cyan)} "
          f"{_c('«'+codename+'»', C.faint)}   "
          f"{_c('orchestrates aircrack-ng · hcxtools · reaver', C.faint)}")
    print()

# ---- table --------------------------------------------------------------
class Table:
    """Minimal box-drawing table. columns = [(header, width, align)]."""
    def __init__(self, columns, title=None):
        self.columns = columns
        self.rows = []
        self.title = title

    def add(self, *cells):
        self.rows.append(list(cells))

    _ANSI = re.compile(r"\033\[[0-9;]*m")

    def _fmt_cell(self, text, width, align):
        text = "" if text is None else str(text)
        visible = self._ANSI.sub("", text)
        vlen = len(visible)
        if vlen > width:
            # overflow: drop color and truncate the plain text safely
            text = visible[: width - 1] + "\u2026"
            vlen = width
        pad = width - vlen
        if align == "r":
            return " " * pad + text
        if align == "c":
            left = pad // 2
            return " " * left + text + " " * (pad - left)
        return text + " " * pad

    def render(self):
        out = []
        sep_top = "┌" + "┬".join("─" * (w + 2) for _, w, _ in self.columns) + "┐"
        sep_mid = "├" + "┼".join("─" * (w + 2) for _, w, _ in self.columns) + "┤"
        sep_bot = "└" + "┴".join("─" * (w + 2) for _, w, _ in self.columns) + "┘"
        header = "│" + "│".join(
            " " + self._fmt_cell(h, w, "c") + " " for h, w, _ in self.columns
        ) + "│"
        out.append(_c(sep_top, C.faint))
        out.append(_c("│", C.faint) + _color_header(header) + "")
        out.append(_c(sep_mid, C.faint))
        for row in self.rows:
            cells = []
            for (h, w, a), val in zip(self.columns, row):
                cells.append(" " + self._fmt_cell(val, w, a) + " ")
            line = _c("│", C.faint) + _c("│", C.faint).join(cells) + _c("│", C.faint)
            out.append(line)
        out.append(_c(sep_bot, C.faint))
        return "\n".join(out)

    def line_count(self):
        return len(self.rows) + 4  # borders + header

def _color_header(header_line):
    # header_line already has outer bars; recolor interior
    inner = header_line.strip("│")
    return _c(inner, C.bold + C.cyan) + _c("│", C.faint)

# ---- live region (for scanning) -----------------------------------------
class Live:
    """Re-render a block of text in place. Call update() repeatedly."""
    def __init__(self):
        self._lines = 0
        self._active = _USE_COLOR

    def update(self, text):
        if not self._active:
            # fall back to occasional reprint
            print(text)
            return
        if self._lines:
            sys.stdout.write(f"\033[{self._lines}A")  # move up
        for ln in text.split("\n"):
            sys.stdout.write("\033[2K" + ln + "\n")   # clear line + write
        self._lines = text.count("\n") + 1
        sys.stdout.flush()

    def stop(self):
        self._lines = 0

# ---- spinner ------------------------------------------------------------
class Spinner:
    FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    def __init__(self, label):
        self.label = label
        self._stop = threading.Event()
        self._t = None
        self._start = time.time()

    def _run(self):
        for fr in itertools.cycle(self.FRAMES):
            if self._stop.is_set():
                break
            el = int(time.time() - self._start)
            frame = _c(fr, C.cyan) if _USE_COLOR else "."
            sys.stdout.write(f"\r{frame} {self.label} {_c(f'({el}s)', C.faint)}   ")
            sys.stdout.flush()
            time.sleep(0.1)

    def __enter__(self):
        if _USE_COLOR:
            self._t = threading.Thread(target=self._run, daemon=True)
            self._t.start()
        else:
            info(self.label + " ...")
        return self

    def set_label(self, label):
        self.label = label

    def __exit__(self, *a):
        self._stop.set()
        if self._t:
            self._t.join(timeout=0.3)
            sys.stdout.write("\r\033[2K")
            sys.stdout.flush()

# ---- prompts ------------------------------------------------------------
def prompt(msg, default=None):
    suffix = f" {_c('['+str(default)+']', C.faint)}" if default is not None else ""
    try:
        ans = input(f"{_c('[?]', C.mag)} {msg}{suffix}: ").strip()
    except EOFError:
        return default
    return ans if ans else default

def confirm(msg, default=False):
    d = "Y/n" if default else "y/N"
    ans = prompt(f"{msg} ({d})")
    if ans is None or ans == "":
        return default
    return ans.lower().startswith("y")

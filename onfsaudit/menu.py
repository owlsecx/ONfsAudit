from __future__ import annotations

from .interactive_modules import module_compare
import sys
import time

from .identity_constants import __website__
from .colour_design_system import C, clear, color, no_color, pause, terminal_width
from .interactive_modules import module_about, module_demo, module_files, module_harden, module_inventory, module_line, module_live, module_options, module_rules, module_settings, module_tree
from .ui_primitives import banner, err, warn

# ═══════════════════════════════════════════════════════════════
# Main menu
# ═══════════════════════════════════════════════════════════════


_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Live System",   "/etc/exports, nfs.conf, idmapd, fstab"),
    ("2",  C.GREEN,   "Audit Root Tree",     "collected filesystem (--root DIR)"),
    ("3",  C.GREEN,   "Audit Files",         "pick exports / nfs.conf / fstab files"),
    ("4",  C.CYAN,    "Analyse Export Line", "paste one /etc/exports line"),
    ("5",  C.CYAN,    "Inventory",           "shares, clients, mounts, daemon"),
    ("6",  C.MAGENTA, "Harden Exports",      "generate hardened exports + nfs.conf"),
    ("7",  C.MAGENTA, "Rule Catalogue",      "rules with CWE / MITRE mapping"),
    ("8",  C.BLUE,    "Option Reference",    "exports(5) options explained"),
    ("9",  C.BLUE,    "Self-Test",           "built-in demo with expected findings"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "severity filter, CIDR limits, save dir"),
    ("A",  C.YELLOW,  "About",               "version & coverage"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1": module_live,
    "2": module_tree,
    "3": module_files,
    "4": module_line,
    "5": module_inventory,
    "6": module_harden,
    "7": module_rules,
    "8": module_options,
    "9": module_demo,
    "C": module_compare,
    "S": module_settings,
    "A": module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if no_color() else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            pause()
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)

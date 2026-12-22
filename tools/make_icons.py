#!/usr/bin/env python3
"""Generate the app's colour icons from Lucide line icons.

usage: tools/make_icons.py LUCIDE_ICONS_DIR

LUCIDE_ICONS_DIR is the icons/ folder of the lucide-static npm package
(npm pack lucide-static). Writes assets/icons/*.svg. Lucide is ISC licensed;
its notice is in LICENSE.

Two styles:
  duo    the line icon in one colour, with its closed shapes tinted in the
         same colour, so icons read as solid objects rather than outlines;
  badge  a rounded tile with a vertical gradient and the line icon in white,
         used for session types in the tree and on tabs.
"""
import re
import sys
from pathlib import Path

BLUE, SKY, GREEN, TEAL = "#3b82f6", "#0ea5e9", "#22a352", "#0d9488"
AMBER, ORANGE, RED, PURPLE = "#e08a0b", "#ea580c", "#e03b3b", "#8b5cf6"
SLATE, PINK = "#71809a", "#db2777"

# name -> (lucide icon, style, colour)
ICONS = {
    # toolbar
    "new-session": ("circle-plus", "duo", GREEN),
    "shell": ("square-terminal", "duo", SLATE),
    "serial": ("cable", "duo", ORANGE),
    "settings": ("settings", "duo", SLATE),
    "snippets": ("notebook-pen", "duo", PURPLE),
    "tunnels": ("arrow-left-right", "duo", TEAL),
    "multiexec": ("zap", "duo", AMBER),
    "import": ("import", "duo", BLUE),
    "connect": ("plug-zap", "duo", GREEN),
    # sidebar tabs and tree
    "sessions": ("list-tree", "duo", BLUE),
    "sftp": ("folder-sync", "duo", AMBER),
    "folder": ("folder", "duo", AMBER),
    "folder-open": ("folder-open", "duo", AMBER),
    "search": ("search", "duo", SLATE),
    "add": ("plus", "duo", GREEN),
    "lock": ("lock", "duo", AMBER),
    # SFTP and tunnel actions
    "file": ("file", "duo", SLATE),
    "link": ("link-2", "duo", SKY),
    "up": ("corner-left-up", "duo", BLUE),
    "home": ("house", "duo", BLUE),
    "refresh": ("refresh-cw", "duo", TEAL),
    "upload": ("upload", "duo", BLUE),
    "download": ("download", "duo", GREEN),
    "new-folder": ("folder-plus", "duo", AMBER),
    "rename": ("pencil", "duo", PURPLE),
    "delete": ("trash-2", "duo", RED),
    "play": ("play", "duo", GREEN),
    "stop": ("square", "duo", RED),
    "send": ("send", "duo", BLUE),
    "reconnect": ("rotate-ccw", "duo", TEAL),
    "close": ("x", "duo", SLATE),
    # session types
    "proto-ssh": ("terminal", "badge", BLUE),
    "proto-telnet": ("router", "badge", SLATE),
    "proto-serial": ("cable", "badge", ORANGE),
    "proto-rdp": ("monitor", "badge", SKY),
    "proto-vnc": ("screen-share", "badge", PURPLE),
    "proto-local": ("laptop", "badge", GREEN),
    "proto-mosh": ("radio-tower", "badge", TEAL),
}


def shapes(svg: str) -> str:
    """The drawing elements of a Lucide SVG."""
    body = re.search(r"<svg[^>]*>(.*)</svg>", svg, re.S).group(1)
    return "\n".join(line.strip() for line in body.strip().splitlines())


def tint_closed(body: str, colour: str) -> str:
    """Fill closed shapes (rects, circles, ellipses, paths ending in Z) with a
    light tint of `colour`; open lines stay lines."""

    def fill(m: re.Match) -> str:
        el = m.group(0)
        closed = el.startswith(("<rect", "<circle", "<ellipse", "<polygon")) or re.search(
            r'd="[^"]*[zZ]\s*"', el
        )
        if not closed:
            return el
        return el.replace(" />", f' fill="{colour}" fill-opacity="0.22" />')

    return re.sub(r"<(?:path|rect|circle|ellipse|polygon|polyline|line)\b[^>]*/>", fill, body)


def lighten(hex_colour: str, amount: float) -> str:
    r, g, b = (int(hex_colour[i : i + 2], 16) for i in (1, 3, 5))
    mix = lambda c: round(c + (255 - c) * amount)
    return f"#{mix(r):02x}{mix(g):02x}{mix(b):02x}"


def duo(body: str, colour: str) -> str:
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">
<g fill="none" stroke="{colour}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
{tint_closed(body, colour)}
</g>
</svg>
"""


def badge(body: str, colour: str, name: str) -> str:
    top, bottom = lighten(colour, 0.25), colour
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24">
<defs><linearGradient id="g-{name}" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="{top}"/><stop offset="1" stop-color="{bottom}"/>
</linearGradient></defs>
<rect x="0.5" y="0.5" width="23" height="23" rx="5.5" fill="url(#g-{name})"/>
<rect x="1" y="1" width="22" height="11" rx="5" fill="#ffffff" fill-opacity="0.12"/>
<g transform="translate(4.2 4.2) scale(0.65)" fill="none" stroke="#ffffff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round">
{body}
</g>
</svg>
"""


def main() -> None:
    src = Path(sys.argv[1])
    out = Path(__file__).resolve().parent.parent / "assets" / "icons"
    out.mkdir(parents=True, exist_ok=True)
    for name, (lucide, style, colour) in ICONS.items():
        body = shapes((src / f"{lucide}.svg").read_text())
        svg = duo(body, colour) if style == "duo" else badge(body, colour, name)
        (out / f"{name}.svg").write_text(svg)
    print(f"wrote {len(ICONS)} icons to {out}")


if __name__ == "__main__":
    main()

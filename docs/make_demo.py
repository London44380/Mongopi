#!/usr/bin/env python3
"""Generate docs/demo.gif: a fake terminal drawn with Pillow from REAL Mongopi
output recorded in docs/demo_*.ansi (no screen capture, no metadata in the
GIF). Target is two closed local ports — never a real external host.

Re-record the output:
    cd docs
    script -qec "stty cols 150; python3 ../mongopi.py --targets 127.0.0.1:27017,127.0.0.1:27018 --authorized --timeout-ms 600 --retries 0 --dump --dump-all" /dev/null | tr -d '\\r' > demo_scan.ansi

Usage: python3 docs/make_demo.py   (needs Pillow)
"""
import re
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

HERE = Path(__file__).resolve().parent
FONT = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", 13)
CW, CH = 8, 17
COLS, ROWS = 150, 20
W, H = COLS * CW + 20, ROWS * CH + 44
BG, FG, BAR = (16, 20, 24, ), (205, 210, 205), (34, 40, 36)
LIGHT = (160, 230, 160)
ANSI = re.compile(r"\x1b\[([0-9;]*)m")


def xterm256(n):
    if n < 16:
        base = [(0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16), (36, 114, 200),
                (188, 63, 188), (17, 168, 205), (229, 229, 229)]
        return base[n % 8]
    if n >= 232:
        v = 8 + (n - 232) * 10
        return (v, v, v)
    n -= 16
    lv = [0, 95, 135, 175, 215, 255]
    return (lv[n // 36], lv[(n // 6) % 6], lv[n % 6])


def parse(text):
    lines, cur, col, pos = [], [], FG, 0

    def put(chunk):
        nonlocal cur
        for ch in chunk:
            if ch == "\n":
                lines.append(cur)
                cur = []
            else:
                cur.append((ch, col))

    for m in ANSI.finditer(text):
        put(text[pos:m.start()])
        pos = m.end()
        p = m.group(1)
        if p in ("0", ""):
            col = FG
        elif p.startswith("38;5;"):
            col = xterm256(int(p.split(";")[2]))
    put(text[pos:])
    if cur:
        lines.append(cur)
    # wrap any line longer than COLS the way a real terminal would
    wrapped = []
    for ln in lines:
        if not ln:
            wrapped.append(ln)
            continue
        for i in range(0, len(ln), COLS):
            wrapped.append(ln[i:i + COLS])
    return wrapped


def render(lines, cursor=True):
    im = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 24], fill=BAR)
    for i, c in enumerate([(200, 70, 60), (210, 180, 60), (90, 170, 100)]):
        d.ellipse([10 + i * 18, 7, 20 + i * 18, 17], fill=c)
    d.text((W // 2 - 60, 5), "mongopi - demo", font=FONT, fill=(190, 205, 190))
    lines = lines[-ROWS:]
    for y, line in enumerate(lines):
        for x, (ch, col) in enumerate(line[:COLS]):
            d.text((10 + x * CW, 32 + y * CH), ch, font=FONT, fill=col)
    if cursor and lines:
        x0 = 10 + min(len(lines[-1]), COLS) * CW
        y0 = 32 + (len(lines) - 1) * CH
        d.rectangle([x0, y0, x0 + CW - 2, y0 + CH - 3], fill=(120, 200, 130))
    return im


frames, durs = [], []


def add(lines, ms, cursor=True):
    frames.append(render(lines, cursor))
    durs.append(ms)


def typed(lines, text, ms=45):
    for i in range(1, len(text) + 1):
        add(lines[:-1] + [lines[-1] + [(c, LIGHT) for c in text[:i]]], ms)
    lines[-1] = lines[-1] + [(c, LIGHT) for c in text]


screen = [[(c, (150, 185, 150)) for c in "$ "]]
add(screen, 500)
typed(screen, "mongopi.py --targets 127.0.0.1:27017,127.0.0.1:27018 --authorized --dump --dump-all")
add(screen, 500, False)
out = parse((HERE / "demo_scan.ansi").read_text())
for i, ln in enumerate(out):
    screen.append(ln)
    add(screen, 90 if i < 6 else 260, False)
screen += [[], [(c, (130, 150, 130)) for c in "# local closed ports only - never a real third-party host"]]
add(screen, 300, False)
add(screen, 3200, False)

frames[0].save(HERE / "demo.gif", save_all=True, append_images=frames[1:], duration=durs,
               loop=0, optimize=True)
print(f"{len(frames)} frames -> docs/demo.gif")

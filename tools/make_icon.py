"""Render the nmapi app icon as crisp vector-ish geometry with supersampling.

Outputs a 1024 master, a 256 RGBA png and a multi-size .ico.
Dev tool only; assets/icon.png is what the binary embeds.
"""
from PIL import Image, ImageDraw, ImageFilter

S = 4          # supersample factor
N = 1024       # master size

BG      = (13, 19, 28, 255)
BG_RIM  = (36, 48, 66, 255)
INK     = (232, 238, 252, 255)
ACCENT  = (76, 141, 255, 255)
ACCENT2 = (120, 172, 255, 255)
SLATE   = (42, 51, 68, 255)


def canvas():
    return Image.new("RGBA", (N * S, N * S), (0, 0, 0, 0))


def s(v):
    return int(v * S)


def rounded_tile():
    img = canvas()
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, N * S - 1, N * S - 1], radius=s(210), fill=BG)
    d.rounded_rectangle([s(10), s(10), N * S - 1 - s(10), N * S - 1 - s(10)],
                        radius=s(200), outline=BG_RIM, width=s(10))
    return img


def variant_nmono():
    """Bold N monogram; the diagonal is the scan pulse."""
    img = rounded_tile()
    d = ImageDraw.Draw(img)
    w = s(100)                     # stroke weight
    top, bot = s(250), s(774)
    left, right = s(310), s(714)
    # diagonal first, tucked inside the verticals so the corners stay clean
    d.line([(left + w // 2, top), (right - w // 2, bot)], fill=ACCENT, width=w)
    d.line([(left, bot), (left, top)], fill=INK, width=w)
    d.line([(right, bot), (right, top)], fill=INK, width=w)
    for x in (left, right):
        d.ellipse([x - w // 2, top - w // 2, x + w // 2, top + w // 2], fill=INK)
        d.ellipse([x - w // 2, bot - w // 2, x + w // 2, bot + w // 2], fill=INK)
    # scan readout under the mark
    py = s(862)
    for i, a in enumerate((255, 165, 80)):
        x0 = s(310) + i * s(146)
        d.rounded_rectangle([x0, py, x0 + s(112), py + s(28)], radius=s(14),
                            fill=(ACCENT[0], ACCENT[1], ACCENT[2], a))
    return img


def variant_terminal():
    """Window chrome, prompt chevron, live cursor. Chosen direction."""
    img = rounded_tile()
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([s(170), s(230), s(854), s(794)], radius=s(70),
                        outline=SLATE, width=s(46))
    d.rounded_rectangle([s(170), s(230), s(854), s(360)], radius=s(70), fill=BG_RIM)
    for i in range(3):
        cx = s(250) + i * s(74)
        d.ellipse([cx - s(22), s(295) - s(22), cx + s(22), s(295) + s(22)], fill=SLATE)
    d.line([(s(300), s(470)), (s(390), s(545)), (s(300), s(620))], fill=INK,
           width=s(60), joint="curve")
    d.rounded_rectangle([s(450), s(590), s(660), s(650)], radius=s(30), fill=ACCENT)
    return img

def variant_grid():
    """Port grid, one column lit, a scan beam crossing it."""
    img = rounded_tile()
    d = ImageDraw.Draw(img)
    cols, rows = 4, 4
    cell, pad, gap = s(150), s(170), s(34)
    lit = {(3, 0), (2, 1), (1, 2), (0, 3)}
    for c in range(cols):
        for r in range(rows):
            x = pad + c * (cell + gap)
            y = pad + r * (cell + gap)
            col = ACCENT if (c, r) in lit else SLATE
            d.rounded_rectangle([x, y, x + cell, y + cell], radius=s(34), fill=col)
    return img


def variant_radar():
    """Quarter sweep arc with three port ticks on the rim."""
    img = rounded_tile()
    d = ImageDraw.Draw(img)
    cx, cy = s(512), s(560)
    radii = [s(180), s(270), s(360)]
    for r in radii:
        d.arc([cx - r, cy - r, cx + r, cy + r], start=200, end=340,
              fill=SLATE, width=s(34))
    r = radii[-1]
    d.arc([cx - r, cy - r, cx + r, cy + r], start=255, end=285,
          fill=ACCENT, width=s(46))
    d.ellipse([cx - s(46), cy - s(46), cx + s(46), cy + s(46)], fill=INK)
    for ang in (240, 270, 300):
        from math import cos, sin, radians
        px = cx + cos(radians(ang)) * r
        py = cy + sin(radians(ang)) * r
        d.ellipse([px - s(30), py - s(30), px + s(30), py + s(30)], fill=ACCENT)
    # base line
    d.rounded_rectangle([s(250), s(800), s(774), s(840)], radius=s(20), fill=INK)
    return img


def down(img, size):
    return img.resize((size, size), Image.LANCZOS)


def save(name, img):
    master = down(img, N)
    master.save(f"assets/_preview_{name}.png")
    print(name, "ok")


def previews():
    """Contact sheet of every variant at 192 / 48 / 16 px, for judging."""
    for name, fn in (("terminal", variant_terminal), ("nmono", variant_nmono),
                     ("grid", variant_grid), ("radar", variant_radar)):
        save(name, fn())

    sheet = Image.new("RGBA", (1400, 300), (245, 246, 248, 255))
    x = 40
    for name in ("terminal", "nmono", "grid", "radar"):
        m = Image.open(f"assets/_preview_{name}.png")
        for size in (192, 48, 16):
            y = 300 - 40 - size
            thumb = m.resize((size, size), Image.LANCZOS)
            sheet.paste(thumb, (x, y), thumb)
            x += size + 20
        x += 30
    sheet.save("assets/_preview_sheet.png")
    print("sheet ok")


def build(final="terminal"):
    """Write assets/icon-1024.png, assets/icon.png and assets/icon.ico."""
    variants = {
        "terminal": variant_terminal,
        "nmono": variant_nmono,
        "grid": variant_grid,
        "radar": variant_radar,
    }
    master = down(variants[final](), N)
    master.save("assets/icon-1024.png")
    icon256 = down(master, 256)
    icon256.save("assets/icon.png")
    icon256.save("assets/icon.ico",
                 sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)])
    print("built", final, icon256.size, icon256.mode)


if __name__ == "__main__":
    previews()
    build()

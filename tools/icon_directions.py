"""Six candidate directions for the nmapi app icon, drawn as geometry.

Dev tool: renders a contact sheet at 192 / 48 / 16 px for choosing one.
The winner is then ported into tools/make_icon.py and assets/.
"""
from PIL import Image, ImageDraw
import math

S = 4
N = 1024

BG      = (13, 19, 28, 255)
BG_RIM  = (40, 54, 74, 255)
INK     = (235, 241, 253, 255)
ACCENT  = (76, 141, 255, 255)
SLATE   = (52, 64, 86, 255)
SLATE_D = (34, 43, 60, 255)


def s(v):
    return int(v * S)


def tile():
    img = Image.new("RGBA", (N * S, N * S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([0, 0, N * S - 1, N * S - 1], radius=s(215), fill=BG)
    d.rounded_rectangle([s(12), s(12), N * S - 1 - s(12), N * S - 1 - s(12)],
                        radius=s(203), outline=BG_RIM, width=s(12))
    return img, d


def d_terminal():
    """Window chrome with a prompt and a live cursor."""
    img, d = tile()
    d.rounded_rectangle([s(170), s(230), s(854), s(794)], radius=s(70),
                        outline=SLATE, width=s(46))
    d.rounded_rectangle([s(170), s(230), s(854), s(360)], radius=s(70), fill=SLATE_D)
    for i in range(3):
        cx = s(250) + i * s(74)
        d.ellipse([cx - s(22), s(295) - s(22), cx + s(22), s(295) + s(22)], fill=SLATE)
    d.line([(s(300), s(470)), (s(390), s(545)), (s(300), s(620))], fill=INK, width=s(60), joint="curve")
    d.rounded_rectangle([s(450), s(590), s(640), s(650)], radius=s(30), fill=ACCENT)
    return img


def d_ports():
    """Vertical port column, one slot lit and open."""
    img, d = tile()
    x0, x1 = s(360), s(664)
    for i in range(4):
        y0 = s(190) + i * s(170)
        y1 = y0 + s(110)
        lit = i == 2
        d.rounded_rectangle([x0, y0, x1, y1], radius=s(36),
                            fill=ACCENT if lit else SLATE_D,
                            outline=ACCENT if lit else SLATE, width=s(18))
    return img


def d_lens():
    """Magnifier over a dot grid."""
    img, d = tile()
    for c in range(3):
        for r in range(3):
            cx = s(250) + c * s(150)
            cy = s(300) + r * s(150)
            if not (c == 2 and r == 2):
                d.ellipse([cx - s(26), cy - s(26), cx + s(26), cy + s(26)], fill=SLATE)
    d.ellipse([s(400), s(340), s(780), s(720)], outline=INK, width=s(62))
    d.line([(s(726), s(666)), (s(850), s(790))], fill=ACCENT, width=s(84))
    d.ellipse([s(526), s(466), s(654), s(594)], fill=ACCENT)
    return img


def d_pulse():
    """Scan pulse: node, two rings, one bright arc."""
    img, d = tile()
    cx, cy = s(512), s(512)
    for r, col in ((s(330), SLATE_D), (s(230), SLATE)):
        d.ellipse([cx - r, cy - r, cx + r, cy + r], outline=col, width=s(44))
    r = s(330)
    d.arc([cx - r, cy - r, cx + r, cy + r], start=250, end=300, fill=ACCENT, width=s(64))
    d.ellipse([cx - s(86), cy - s(86), cx + s(86), cy + s(86)], fill=INK)
    return img


def d_brackets():
    """Code brackets around a lit port."""
    img, d = tile()
    d.line([(s(400), s(250)), (s(230), s(512)), (s(400), s(774))], fill=INK, width=s(78), joint="curve")
    d.line([(s(624), s(250)), (s(794), s(512)), (s(624), s(774))], fill=INK, width=s(78), joint="curve")
    d.ellipse([s(512) - s(74), s(512) - s(74), s(512) + s(74), s(512) + s(74)], fill=ACCENT)
    return img


def d_pin():
    """Rj-style jack with a live link dot."""
    img, d = tile()
    d.rounded_rectangle([s(300), s(300), s(724), s(724)], radius=s(120), fill=SLATE_D)
    for i in range(4):
        x = s(360) + i * s(90)
        d.rounded_rectangle([x, s(390), x + s(44), s(600)], radius=s(22),
                            fill=ACCENT if i == 1 else SLATE)
    d.rounded_rectangle([s(300), s(660), s(724), s(748)], radius=s(44), fill=INK)
    return img


VARIANTS = {
    "terminal": d_terminal,
    "ports": d_ports,
    "lens": d_lens,
    "pulse": d_pulse,
    "brackets": d_brackets,
    "pin": d_pin,
}


def render():
    names = list(VARIANTS)
    cell = 220
    sheet = Image.new("RGBA", (len(names) * (cell + 24) + 24, 420), (246, 247, 250, 255))
    x = 24
    for name in names:
        master = VARIANTS[name]().resize((N, N), Image.LANCZOS)
        for size, y in ((192, 24), (48, 240), (16, 310)):
            thumb = master.resize((size, size), Image.LANCZOS)
            sheet.paste(thumb, (x, y), thumb)
        x += cell + 24
    sheet.save("assets/_directions.png")
    print("directions sheet ok")


if __name__ == "__main__":
    render()

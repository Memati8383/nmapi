#!/usr/bin/env python3
"""nmapi arayüz atlası — ekran görüntülerinden tek sayfalık künye üretir.

Girdi : images/screenshots/gui-*.png
Çıktı : images/atlas.png
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "images" / "screenshots"
OUT = ROOT / "images" / "atlas.png"

CAPTIONS = [
    ("gui-01-welcome.png", "Karşılama — hızlı başlangıç kartları"),
    ("gui-02-results.png", "Canlı sonuçlar — port tablosu"),
    ("gui-02b-selected.png", "Seçili port — ayrıntı paneli"),
    ("gui-03-hosts.png", "Hostlar sekmesi"),
    ("gui-04-warnings.png", "Uyarılar sekmesi"),
    ("gui-05-1920x1080.png", "1920×1080 tam ekran"),
    ("gui-06-900px.png", "900 px dar pencere"),
    ("gui-07-1280x800.png", "1280×800 dengeli görünüm"),
    ("gui-08-english.png", "İngilizce arayüz"),
    ("gui-09-error.png", "Hata durumu — geçersiz hedef"),
]

BG = (10, 14, 22)
CARD = (17, 24, 38)
LINE = (34, 53, 79)
INK = (238, 244, 255)
SOFT = (129, 150, 178)
ACCENT = (61, 139, 255)
BLUE2 = (95, 211, 255)

MARGIN = 46
GAP = 30
COLS = 3
TILE_W = 560
TILE_H = 350
LABEL_H = 56
ROWS = (len(CAPTIONS) + COLS - 1) // COLS

W = MARGIN * 2 + COLS * TILE_W + (COLS - 1) * GAP
H = 132 + ROWS * (TILE_H + LABEL_H) + (ROWS - 1) * GAP + MARGIN


def font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont:
    base = Path(r"C:\Windows\Fonts")
    name = "segoeuib.ttf" if bold else "segoeui.ttf"
    try:
        return ImageFont.truetype(str(base / name), size)
    except OSError:
        return ImageFont.load_default()


def mono(size: int) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(r"C:\Windows\Fonts\consola.ttf", size)
    except OSError:
        return ImageFont.load_default()


def fit(img: Image.Image, w: int, h: int) -> Image.Image:
    img = img.convert("RGB")
    scale = min(w / img.width, h / img.height)
    nw, nh = max(1, int(img.width * scale)), max(1, int(img.height * scale))
    return img.resize((nw, nh), Image.LANCZOS)


def main() -> None:
    sheet = Image.new("RGB", (W, H), BG)
    draw = ImageDraw.Draw(sheet)

    # header
    draw.text((MARGIN, 44), "nmapi", font=font(46, True), fill=INK)
    w_nmapi = draw.textlength("nmapi", font=font(46, True))
    draw.text((MARGIN + w_nmapi + 16, 58), "arayüz atlası", font=font(26), fill=SOFT)
    draw.text(
        (W - MARGIN, 58),
        f"{len(CAPTIONS)} kare · 1280×800 taban",
        font=mono(18),
        fill=SOFT,
        anchor="ra",
    )
    draw.line([(MARGIN, 108), (W - MARGIN, 108)], fill=LINE, width=2)

    for i, (file, caption) in enumerate(CAPTIONS):
        col, row = i % COLS, i // COLS
        x = MARGIN + col * (TILE_W + GAP)
        y = 132 + row * (TILE_H + LABEL_H + GAP)

        # card
        draw.rounded_rectangle([x, y, x + TILE_W, y + TILE_H + LABEL_H], radius=14, fill=CARD, outline=LINE, width=2)

        src = SRC / file
        if src.exists():
            shot = fit(Image.open(src), TILE_W - 16, TILE_H - 16)
            sx = x + (TILE_W - shot.width) // 2
            sy = y + (TILE_H - shot.height) // 2
            sheet.paste(shot, (sx, sy))

        # label row
        ly = y + TILE_H + 8
        draw.text((x + 16, ly), f"{i + 1:02d}", font=mono(22), fill=ACCENT)
        draw.text((x + 52, ly), caption, font=font(19), fill=INK)

    OUT.parent.mkdir(parents=True, exist_ok=True)
    sheet.save(OUT, optimize=True)
    print(f"wrote {OUT.relative_to(ROOT)} — {W}x{H}")


if __name__ == "__main__":
    main()

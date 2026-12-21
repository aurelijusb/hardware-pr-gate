#!/usr/bin/env python3
"""Render the extension icons (16/32/48/128 px) and the store icon.

    python3 store/make_icons.py      # needs Pillow; output is committed

Drawn at 1024 px and downscaled, so small sizes stay crisp.
"""

from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parents[1]
BLUE, WHITE, GREEN = (31, 111, 235, 255), (255, 255, 255, 255), (46, 160, 67, 255)


def draw(size: int = 1024) -> Image.Image:
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 128
    d.rounded_rectangle([4 * s, 4 * s, 124 * s, 124 * s], radius=26 * s, fill=BLUE)
    # Key: ring + shaft + two teeth (white)
    d.ellipse([18 * s, 30 * s, 62 * s, 74 * s], fill=WHITE)
    d.ellipse([30 * s, 42 * s, 50 * s, 62 * s], fill=BLUE)
    d.rectangle([58 * s, 47 * s, 108 * s, 57 * s], fill=WHITE)
    d.rectangle([88 * s, 57 * s, 97 * s, 72 * s], fill=WHITE)
    d.rectangle([101 * s, 57 * s, 108 * s, 66 * s], fill=WHITE)
    # Check badge (approved)
    d.ellipse([70 * s, 74 * s, 116 * s, 120 * s], fill=GREEN, outline=WHITE, width=int(5 * s))
    d.line([(81 * s, 97 * s), (90 * s, 106 * s), (106 * s, 87 * s)], fill=WHITE, width=int(8 * s), joint="curve")
    return img


def main() -> None:
    big = draw()
    out = ROOT / "extension" / "src" / "icons"
    out.mkdir(parents=True, exist_ok=True)
    for px in (16, 32, 48, 128):
        big.resize((px, px), Image.LANCZOS).save(out / f"icon{px}.png", optimize=True)
    big.resize((128, 128), Image.LANCZOS).save(ROOT / "store" / "store-icon-128.png", optimize=True)
    print("icons written to", out)


if __name__ == "__main__":
    main()

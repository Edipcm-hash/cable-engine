#!/usr/bin/env python3
"""Render captured console output as a terminal card PNG for the docs.

The image is not a mock: it is the real text produced by the command, laid out
monospace. Regenerate with:

    python tools/terminal_image.py help.txt docs/images/help.png --title "cable.exe --help"
"""
import argparse
import os

from PIL import Image, ImageDraw, ImageFont

BG = "#0d1117"
BAR = "#161b22"
TEXT = "#c9d1d9"
DIM = "#8b949e"
GREEN = "#3fb950"
RED = "#f85149"
ACCENT = "#58a6ff"
BORDER = "#30363d"


def line_color(text):
    stripped = text.strip()
    if stripped.startswith(("ok ", "ok  ")) or stripped.startswith("sonuç:") or stripped.startswith("PASS"):
        return GREEN
    if stripped.startswith(("FAIL", "HATA", "hata:")):
        return RED
    if stripped.startswith(("Cable Engine", "TÜNEL", "ÇIKIŞLAR", "TEST")):
        return ACCENT
    return TEXT


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input")
    parser.add_argument("output")
    parser.add_argument("--title", default="cable.exe")
    parser.add_argument("--font", default=r"C:\Windows\Fonts\consola.ttf")
    parser.add_argument("--size", type=int, default=15)
    parser.add_argument("--max-width", type=int, default=104)
    args = parser.parse_args()

    with open(args.input, encoding="utf-8") as handle:
        raw = [line.rstrip("\n") for line in handle]

    lines = []
    for line in raw:
        while len(line) > args.max_width:
            lines.append(line[: args.max_width])
            line = "    " + line[args.max_width:]
        lines.append(line)
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        raise SystemExit("input is empty")

    font = ImageFont.truetype(args.font, args.size)
    bold = ImageFont.truetype(args.font.replace("consola.ttf", "consolab.ttf"), args.size)
    char_width = font.getlength("M")
    line_height = args.size + 7
    padding = 22
    bar_height = 36

    width = int(max(font.getlength(line) for line in lines) + padding * 2)
    height = bar_height + padding * 2 + line_height * len(lines)
    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)

    draw.rounded_rectangle([0, 0, width - 1, height - 1], radius=10, outline=BORDER, width=1)
    draw.rounded_rectangle([0, 0, width - 1, bar_height], radius=10, fill=BAR)
    draw.rectangle([0, bar_height - 10, width - 1, bar_height], fill=BAR)

    for index, color in enumerate(("#f85149", "#d29922", "#3fb950")):
        cx = 18 + index * 18
        draw.ellipse([cx, bar_height // 2 - 5, cx + 10, bar_height // 2 + 5], fill=color)
    draw.text((width // 2, bar_height // 2), args.title, font=font, fill=DIM, anchor="mm")

    y = bar_height + padding
    for line in lines:
        draw.text((padding, y), line, font=font, fill=line_color(line))
        y += line_height

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    image.save(args.output, "PNG", optimize=True)
    print("%s  %dx%d  %d lines" % (args.output, width, height, len(lines)))


if __name__ == "__main__":
    main()

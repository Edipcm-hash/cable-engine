#!/usr/bin/env python3
"""GitHub social preview card (1280x640) for Cable Engine.

    python tools/social_preview.py docs/images/social-preview.png

Upload the result in the repository settings (Social preview); git cannot set it.
"""
import argparse

from PIL import Image, ImageDraw, ImageFont

BG = "#0d1117"
PANEL = "#161b22"
BORDER = "#30363d"
TEXT = "#c9d1d9"
DIM = "#8b949e"
ACCENT = "#58a6ff"
GREEN = "#3fb950"
YELLOW = "#d29922"

FONT_DIR = r"C:\Windows\Fonts"


def font(name, size):
    return ImageFont.truetype(FONT_DIR + "\\" + name, size)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output")
    args = parser.parse_args()

    width, height = 1280, 640
    image = Image.new("RGB", (width, height), BG)
    draw = ImageDraw.Draw(image)

    # frame
    draw.rounded_rectangle([24, 24, width - 24, height - 24], radius=18, outline=BORDER, width=2)
    draw.rectangle([24, 24, 32, height - 24], fill=ACCENT)

    regular = font("segoeui.ttf", 26)
    small = font("segoeui.ttf", 21)
    bold = font("segoeuib.ttf", 68)
    medium = font("segoeuib.ttf", 30)
    mono = font("consola.ttf", 20)

    draw.text((72, 78), "Cable Engine", font=bold, fill="#ffffff")
    draw.text((74, 168), "Split tunnel and data plane for Windows, one executable.", font=regular, fill=TEXT)

    pill = "2.0.0 · MIT · Windows 10/11 x64 · .NET Framework 4.8"
    box = draw.textbbox((0, 0), pill, font=small)
    draw.rounded_rectangle([74, 214, 74 + (box[2] - box[0]) + 32, 214 + 40], radius=20, fill=PANEL, outline=BORDER)
    draw.text((90, 222), pill, font=small, fill=ACCENT)

    lines = [
        (GREEN, "WARP and DPI capture"),
        (ACCENT, "SOCKS5 · HTTP CONNECT · VLESS/TLS"),
        (YELLOW, "IPv6: block, or tunnel TCP and UDP"),
        (GREEN, "Fail-closed: a crash cannot leak"),
        (DIM, "sing-box config compatibility"),
    ]
    y = 300
    for color, text in lines:
        draw.ellipse([76, y + 8, 88, y + 20], fill=color)
        draw.text((104, y), text, font=regular, fill=TEXT)
        y += 44

    # right: packet path
    x0, y0, w, h = 820, 150, 360, 44
    boxes = ["Applications", "wintun TUN  ·  IPv4 + IPv6", "TcpStack / UdpRelay", "Outbound chain", "Internet"]
    for index, label in enumerate(boxes):
        top = y0 + index * 72
        draw.rounded_rectangle([x0, top, x0 + w, top + h], radius=9, fill=PANEL, outline=BORDER)
        draw.text((x0 + 16, top + 10), label, font=mono, fill=TEXT if index else DIM)
        if index < len(boxes) - 1:
            cx = x0 + w // 2
            draw.line([cx, top + h, cx, top + 72 - 8], fill=DIM, width=2)
            draw.polygon([(cx - 6, top + 72 - 14), (cx + 6, top + 72 - 14), (cx, top + 72 - 6)], fill=DIM)

    draw.text((74, 566), "github.com/Edipcm-hash/cable-engine", font=mono, fill=DIM)
    draw.text((width - 74, 566), "no download · no config files", font=small, fill=DIM, anchor="ra")

    image.save(args.output, "PNG", optimize=True)
    print(args.output)


if __name__ == "__main__":
    main()

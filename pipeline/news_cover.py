from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

COVER_FONT = Path(__file__).resolve().parent / "fonts" / "DejaVuSans-Bold.ttf"


def cover_font(size):
    with COVER_FONT.open("rb") as font:
        return ImageFont.truetype(font, size)


def wrap_title(title, font, width):
    lines = [""]
    for word in title.split():
        candidate = f"{lines[-1]} {word}".strip()
        if font.getlength(candidate) <= width:
            lines[-1] = candidate
            continue
        if lines[-1]:
            lines.append("")
        for char in word:
            if font.getlength(lines[-1] + char) > width:
                lines.append("")
            lines[-1] += char
    return "\n".join(lines)


def write_cover(draft, directory):
    image = Image.new("RGB", (1200, 630), "#15191F")
    draw = ImageDraw.Draw(image)
    gold, cream, line = "#F1BD75", "#F6EAD5", "#725943"
    for x in range(0, 1200, 22):
        for y in range(0, 630, 22):
            draw.point((x, y), fill="#4D4240")
    draw.rectangle((44, 44, 1156, 586), fill="#20252B", outline=line, width=2)
    draw.line(((45, 89), (45, 45), (89, 45)), fill=gold, width=5)
    draw.line(((1111, 585), (1155, 585), (1155, 541)), fill=gold, width=5)
    draw.polygon(((89, 116), (116, 96), (155, 96), (182, 116), (155, 136), (116, 136)),
                 outline=gold, width=4)
    draw.polygon(((125, 116), (135, 108), (145, 116), (135, 124)), fill=cream)
    draw.text((204, 116), "ZeroDayRadar  /  Noticia", font=cover_font(32),
              fill=gold, anchor="lm")
    draw.line((90, 170, 1110, 170), fill=line, width=2)
    for size in range(64, 23, -4):
        font = cover_font(size)
        title = wrap_title(draft.title, font, 1010)
        _, top, _, bottom = draw.multiline_textbbox((0, 0), title, font=font, spacing=10)
        if bottom - top <= 300:
            break
    draw.multiline_text((90, 190 - top), title, font=font, fill=cream, spacing=10)
    draw.text((90, 537), f"Fuente: {draft.sources[0]['name']}", font=cover_font(28),
              fill=gold, anchor="lm")
    target = directory / draft.image
    target.parent.mkdir(parents=True, exist_ok=True)
    image.save(target, format="PNG")

"""
captcha_gen.py
Generates a real distorted-text CAPTCHA image (PNG bytes) using Pillow.
No external CAPTCHA service/API is used — this is generated fresh, server-side,
for every request and the answer is stored server-side in the session.
"""

import random
import string
import io
from PIL import Image, ImageDraw, ImageFont


def generate_captcha_text(length=5):
    chars = string.ascii_uppercase + string.digits
    chars = chars.replace("O", "").replace("0", "").replace("I", "").replace("1", "")
    return "".join(random.choice(chars) for _ in range(length))


def render_captcha_image(text, width=260, height=90):
    """
    Generates a clearly legible CAPTCHA: large bold characters, high contrast,
    even spacing, only a couple of faint background lines for basic bot
    resistance (no heavy noise, no per-letter rotation that hurts readability).
    """
    image = Image.new("RGB", (width, height), color=(255, 255, 255))
    draw = ImageDraw.Draw(image)

    # a couple of very faint guide lines behind the text (light, doesn't obscure letters)
    for _ in range(3):
        y = random.randint(15, height - 15)
        draw.line((0, y, width, y + random.randint(-10, 10)), fill=(225, 230, 240), width=2)

    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 44)
    except Exception:
        font = ImageFont.load_default()

    # evenly spaced, upright, high-contrast navy letters with slight alternating baseline shift
    n = len(text)
    spacing = (width - 40) // n
    x_cursor = 25
    colors = [(11, 29, 58), (20, 42, 82), (0, 0, 0)]
    for i, ch in enumerate(text):
        y = 18 if i % 2 == 0 else 12
        draw.text((x_cursor, y), ch, font=font, fill=random.choice(colors))
        x_cursor += spacing

    # thin border so it reads as a distinct, clean widget
    draw.rectangle((0, 0, width - 1, height - 1), outline=(220, 224, 235), width=1)

    buf = io.BytesIO()
    image.save(buf, format="PNG")
    buf.seek(0)
    return buf

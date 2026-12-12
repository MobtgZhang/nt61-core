"""Render NT61's original game icons at the shell and PE resource sizes."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parents[1] / "crates/desktop/src/applications"
SIZE = 256
LANCZOS = Image.Resampling.LANCZOS


def layer(draw):
    result = Image.new("RGBA", (SIZE, SIZE))
    draw(ImageDraw.Draw(result))
    return result


def spade(draw, x, y, radius, color):
    def coords(points):
        return [(x + radius * a, y + radius * b) for a, b in points]
    draw.polygon(coords([(0, -1), (-.81, -.06), (-.73, .53), (-.4, .66),
                         (-.07, .45), (-.25, .92), (.25, .92), (.07, .45),
                         (.4, .66), (.73, .53), (.81, -.06)]), fill=color)
    draw.ellipse(coords([(-.88, -.33), (.02, .61)]), fill=color)
    draw.ellipse(coords([(-.02, -.33), (.88, .61)]), fill=color)


def heart(draw, x, y, radius, color):
    draw.ellipse((x-radius, y-radius*.78, x, y+radius*.22), fill=color)
    draw.ellipse((x, y-radius*.78, x+radius, y+radius*.22), fill=color)
    draw.polygon([(x-radius*.97, y-radius*.19), (x, y+radius),
                  (x+radius*.97, y-radius*.19)], fill=color)


def diamond(draw, x, y, radius, color):
    draw.polygon([(x, y-radius), (x+radius*.72, y), (x, y+radius),
                  (x-radius*.72, y)], fill=color)


def playing_card(angle, suit, court=False):
    image = Image.new("RGBA", (140, 194))
    d = ImageDraw.Draw(image)
    d.rounded_rectangle((1, 2, 139, 192), radius=10, fill="#626d78")
    for y in range(4, 189):
        tone = 255 - (y - 4) * 20 // 185
        d.line((4, y, 135, y), fill=(tone, tone, min(tone+2, 255), 255))
    d.rounded_rectangle((2, 3, 137, 190), radius=8, outline="#a1a5ae", width=2)
    color = "#18252e" if suit is spade else "#b81224"
    font = ImageFont.load_default(size=27)
    d.text((12, 4), "J" if court else "A", font=font, fill=color)
    suit(d, 21, 41, 9, color)
    suit(d, 119, 154, 9, color)
    d.text((109, 158), "J" if court else "A", font=font, fill=color)
    if court:
        d.rounded_rectangle((27, 42, 114, 150), 4, fill="#242444", outline="#d0a63d", width=4)
        for up in (False, True):
            def box(x, y, w, h):
                return (139-x-w, 193-y-h, 139-x, 193-y) if up else (x, y, x+w, y+h)
            d.rectangle(box(42, 49, 58, 12), fill="#f3c751")
            d.ellipse(box(49, 61, 43, 31), fill="#fce1a9")
            d.polygon([(44, 81), (30, 101), (109, 101), (94, 81)] if not up
                      else [(95, 112), (109, 92), (30, 92), (45, 112)], fill="#932b37")
            d.line(box(49, 80, 42, 19), fill="#edbe51", width=5)
    else:
        suit(d, 70, 96, 38, color)
    return image.rotate(angle, resample=Image.Resampling.BICUBIC, expand=True)


def center(canvas, sprite, x, y):
    canvas.alpha_composite(sprite, (x-sprite.width//2, y-sprite.height//2))


def spider(d):
    for side in (-1, 1):
        for index, (x, y) in enumerate([(55, 69), (68, 101), (73, 143), (66, 189)]):
            kx = 122 + side*x
            ky = y - 16
            end = (kx + side*(33 if index < 3 else 12), y + 20 + index*3)
            joints = [(122, 119+index*6), (kx, ky), end]
            d.line(joints, fill="#312353", width=10-index, joint="curve")
            d.line([(x, y-2) for x, y in joints], fill="#9985d4", width=3)
    d.ellipse((97, 54, 155, 136), fill="#322355", outline="#241737", width=3)
    d.ellipse((105, 60, 149, 126), fill="#523e80")
    d.ellipse((114, 63, 144, 120), fill="#763b63")
    d.ellipse((120, 69, 140, 108), fill="#bc2140")
    d.ellipse((103, 119, 144, 157), fill="#332653")
    d.ellipse((108, 120, 136, 144), fill="#6653a0")
    d.ellipse((111, 148, 120, 158), fill="#a58fd1")
    d.ellipse((127, 148, 136, 158), fill="#a58fd1")


def chess(d):
    pieces = [
        ([(24, 191), (31, 177), (45, 168), (64, 127), (61, 119),
          (44, 133), (27, 121), (27, 112), (56, 76), (63, 61), (77, 72),
          (94, 91), (101, 126), (92, 169), (109, 187), (110, 207), (25, 207)],
         "#39464d", "#a4adb0"),
        ([(90, 216), (91, 198), (108, 183), (116, 153), (118, 111),
          (107, 105), (106, 94), (119, 90), (120, 74), (109, 54),
          (121, 47), (125, 38), (125, 32), (116, 32), (116, 22),
          (125, 22), (125, 14), (135, 14), (135, 22), (144, 22),
          (144, 32), (135, 32), (135, 39), (140, 47), (151, 54),
          (140, 74), (141, 90), (155, 94), (153, 105), (142, 111),
          (144, 153), (153, 185), (168, 198), (168, 216)],
         "#c1c6c9", "#f9ffff"),
        ([(157, 224), (156, 212), (169, 201), (176, 173), (167, 166),
          (181, 158), (197, 158), (210, 166), (202, 173), (208, 200),
          (224, 212), (225, 224)], "#384149", "#929da4"),
    ]
    for n, (shape, fill, edge) in enumerate(pieces):
        d.polygon(shape, fill=fill, outline="#26323d", width=3)
        d.line(shape[:10], fill=edge, width=4)
        left, right, bottom = [(25, 110, 208), (89, 168, 218), (156, 225, 227)][n]
        d.ellipse((left, bottom-15, right, bottom+1), fill=fill, outline="#3b454d", width=2)
        d.arc((left+5, bottom-14, right-5, bottom-1), 5, 170, edge, width=3)
    d.ellipse((169, 128, 207, 164), fill="#384149", outline="#22282c", width=2)
    d.arc((172, 131, 203, 161), 180, 270, "#a6afb7", width=4)


def mahjong(d):
    d.rounded_rectangle((58, 32, 211, 222), 15, fill="#285428")
    d.polygon([(44, 29), (195, 29), (210, 44), (207, 210), (190, 224),
               (46, 206)], fill="#77a648")
    d.rounded_rectangle((39, 29, 196, 222), 14, fill="#af9265", outline="#725d3d", width=3)
    d.rounded_rectangle((42, 29, 187, 214), 12, fill="#fff2ce", outline="#d2bd8e", width=3)
    red = "#9b2423"
    d.line([(78, 157), (94, 125), (122, 113), (145, 126), (151, 150),
            (140, 174), (112, 184), (86, 172), (89, 149), (110, 142),
            (125, 151), (118, 164), (102, 163)], fill=red, width=8, joint="curve")
    d.line([(109, 125), (103, 100), (114, 83), (140, 76), (152, 87),
            (135, 100), (120, 96), (114, 109)], fill=red, width=8, joint="curve")
    for points in [[(112, 83), (96, 68), (100, 55)], [(124, 81), (129, 63), (150, 59)],
                   [(102, 111), (81, 100), (69, 109)], [(130, 116), (156, 112), (169, 122)],
                   [(93, 136), (72, 126), (63, 134)], [(146, 160), (160, 173), (157, 187)]]:
        d.line(points, fill=red, width=5, joint="curve")
    d.ellipse((131, 83, 136, 88), fill="#4e232c")


def artwork(game):
    shadow = layer(lambda d: d.ellipse((31, 196, 239, 235), fill="#17283a65"))
    image = shadow.filter(ImageFilter.GaussianBlur(9))
    if game == "solitaire":
        center(image, playing_card(6, diamond), 146, 129)
        center(image, playing_card(-15, spade), 112, 123)
    elif game == "spider_solitaire":
        center(image, playing_card(-15, diamond), 125, 129)
        image.alpha_composite(layer(spider))
    elif game == "freecell":
        center(image, playing_card(5, spade, court=True), 129, 125)
    elif game == "hearts":
        center(image, playing_card(-16, heart), 130, 127)
        image.alpha_composite(layer(lambda d: heart(d, 120, 113, 82, "#b80e22")))
        image.alpha_composite(layer(lambda d: heart(d, 119, 107, 77, "#e31d31")))
        highlight = layer(lambda d: d.ellipse((57, 64, 117, 89), fill="#ffb7bbad"))
        image.alpha_composite(highlight.filter(ImageFilter.GaussianBlur(7)))
    elif game == "chess":
        image.alpha_composite(layer(chess))
    else:
        image.alpha_composite(layer(mahjong))
    return image


if __name__ == "__main__":
    for name in ("solitaire", "spider_solitaire", "freecell", "hearts", "chess", "mahjong"):
        image = artwork(name)
        directory = ROOT / "games" / name / "resources"
        directory.mkdir(parents=True, exist_ok=True)
        image.save(directory / "icon.ico", sizes=[(n,n) for n in (16,24,32,48,64,256)])
        for size in (16,24,32,48,64):
            (directory / f"icon-{size}.rgba").write_bytes(image.resize((size,size), LANCZOS).tobytes())


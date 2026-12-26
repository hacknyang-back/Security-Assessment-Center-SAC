#!/usr/bin/env python3
"""홈페이지 카드의 프리즘 그림(docs/brand/prism-card.webp)으로 Prism이 쓰는 그림을 모두 만든다.

쓰는 법: python3 scripts/brand_crop.py      Pillow가 있어야 한다(우분투의 python3-pil이면 된다. Prism을 실행할 때는 필요 없다)
  web/public/img/prism-{96,176}.png         메뉴와 로그인. 배경, 몸, 소품까지 그대로 두고 무지개 테두리를 두른 카드
  web/public/img/prism-tab-{32,64}.png      탭 아이콘. 같은 그림을 얼굴 쪽으로 가까이 잡은 것
  web/public/img/prism-touch.png            휴대폰 홈 화면. 휴대폰이 모서리를 스스로 깎으므로 테두리가 없는 네모
  docs/brand/prism.png                      README
테두리의 굵기와 색은 홈페이지와 같다(css/site.css의 .ring, css/cats.css의 .c-prism). 그림의 출처: docs/brand/PROVENANCE.md
"""
from pathlib import Path

from PIL import Image, ImageDraw

ROOT = Path(__file__).resolve().parent.parent
RAINBOW, INK = ("#ff4d5e", "#ffb020", "#4cd07d", "#4aa8ff", "#8f5cff", "#ff4d5e"), "#3b2519"
FACE = (39, 0, 255, 216)  # 두 귀와 수염까지 든 머리. 네모는 원본(300x300) 안에 있어야 한다. 밖으로 나가면 그 자리가 검게 채워진다
BIG = 1408                # 이 크기로 그린 뒤 줄인다


def disc(margin):
    m = Image.new("L", (BIG, BIG), 0)
    ImageDraw.Draw(m).ellipse((margin, margin, BIG - 1 - margin, BIG - 1 - margin), fill=255)
    return m


def rainbow():
    """CSS의 conic-gradient와 같다. 맨 위에서 시작해 시계 방향으로 돈다."""
    stops = [tuple(int(c[i:i + 2], 16) for i in (1, 3, 5)) for c in RAINBOW]
    out, steps = Image.new("RGBA", (BIG, BIG)), 1440
    draw = ImageDraw.Draw(out)
    for n in range(steps):
        at = n / steps * (len(stops) - 1)
        a, b, t = stops[int(at)], stops[int(at) + 1], at % 1
        # 조각의 끝을 조금 겹쳐 사이가 비지 않게 한다. pieslice의 0도는 오른쪽이라 90도를 뺀다
        draw.pieslice((-BIG, -BIG, 2 * BIG, 2 * BIG), n * 360 / steps - 90, (n + 1.5) * 360 / steps - 90, fill=tuple(round(x + (y - x) * t) for x, y in zip(a, b)))
    return out


def card(picture, ink=2.5 / 124, ring=.045):
    """테두리를 두른 그림. ink와 ring은 전체 폭에 대한 굵기의 비율이다."""
    ink, edge = BIG * ink, BIG * (ink + ring)
    at, side = round(edge), round(BIG - 2 * edge)
    c = rainbow()
    c.paste(picture.resize((side, side), Image.LANCZOS), (at, at), disc(edge).crop((at, at, at + side, at + side)))
    out = Image.new("RGBA", (BIG, BIG), INK)
    out.paste(c, (0, 0), disc(ink))
    out.putalpha(disc(0))
    return out


def main() -> None:
    picture = Image.open(ROOT / "docs/brand/prism-card.webp").convert("RGB")
    w, h = picture.size
    if not (0 <= FACE[0] < FACE[2] <= w and 0 <= FACE[1] < FACE[3] <= h and FACE[2] - FACE[0] == FACE[3] - FACE[1]):
        raise SystemExit(f"FACE {FACE}는 원본 {w}x{h} 안의 정사각형이어야 한다")
    whole, tab = card(picture), card(picture.crop(FACE), ink=0, ring=.06)
    img = ROOT / "web/public/img"
    for im, size, path in ((whole, 96, img / "prism-96.png"), (whole, 176, img / "prism-176.png"), (tab, 32, img / "prism-tab-32.png"),
                           (tab, 64, img / "prism-tab-64.png"), (picture, 180, img / "prism-touch.png"), (whole, 352, ROOT / "docs/brand/prism.png")):
        im.resize((size, size), Image.LANCZOS).save(path, optimize=True)
        print(path.relative_to(ROOT), size)


if __name__ == "__main__":
    main()

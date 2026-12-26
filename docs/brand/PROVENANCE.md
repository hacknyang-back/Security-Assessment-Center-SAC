# 프리즘 그림의 출처

| | |
|---|---|
| 원본 | HackNyang 홈페이지의 프리즘 카드에 쓰는 그림 파일 그대로입니다. <https://hacknyang-back.github.io/img/face/prism.webp>, 2026-12-26에 받음 |
| 권리 | HackNyang. 이 저장소의 Apache-2.0 라이선스에 들어 있지 않습니다([이름과 그림](../../BRAND.md)) |
| 모습 | 무지개 고글을 쓰고 프리즘을 든 하얀 냥이 |
| 만든 방법 | `python3 scripts/brand_crop.py`(Pillow 필요). 홈페이지와 같은 굵기로 무지개 테두리(`#ff4d5e`, `#ffb020`, `#4cd07d`, `#4aa8ff`, `#8f5cff`, 다시 `#ff4d5e`)와 바깥 선(`#3b2519`)을 두르고 줄입니다. 배경, 몸, 소품까지 그대로이고, 다시 그리거나 색을 바꾸지 않았습니다 |
| v0.5.0까지 | 삼각형 표식 `web/public/prism.svg`였습니다. 홈페이지와 제품에서 같은 냥이가 보이도록 바꿨습니다 |

## 파일

| 파일 | 크기 | 쓰는 곳 | SHA-256 |
|---|---|---|---|
| `docs/brand/prism-card.webp` | 300 × 300 | 아래 그림 모두의 원본 | `f54effb6196b20317c16842359a6cc2f9742afcb3509ffacf888a5593afcdd85` |
| `web/public/img/prism-176.png` | 176 × 176, 테두리 | 로그인(72px) | `a9551701d045a124aea2d0f9ac5b94e83e017c5c07b5b00f9495ceec67ab8259` |
| `web/public/img/prism-96.png` | 96 × 96, 테두리 | 메뉴(36~42px) | `64d81db98ad716ab2b7785704d2cd118f1ec69c330a3b283b17335522c9f625f` |
| `web/public/img/prism-tab-64.png` | 64 × 64, 얼굴 쪽 | 탭 아이콘 | `3bef10dce4199dbbfab5d11f288872a662842ef5374553dc159948c03fb88d0a` |
| `web/public/img/prism-tab-32.png` | 32 × 32, 얼굴 쪽 | 탭 아이콘 | `d34f230c745755a104dfbecb4f77540238b6f5b02db5e468f5511ee89dbac6ba` |
| `web/public/img/prism-touch.png` | 180 × 180, 네모 | 휴대폰 홈 화면 | `bdf51d2bea2e4ec66468cda40c9b77faeb348500caf99c27a69da39be7bc0718` |
| `docs/brand/prism.png` | 352 × 352, 테두리 | README | `6f4bac38afc924261e282602692247d76a1447e082b5b770cf246e12434ddc03` |

## 규칙

- 그림이 스스로 둥글고 테두리가 있습니다. 제품이 바탕, 테두리, 그림자를 더하지 않습니다.
- 탭 아이콘은 16~32px로 아주 작아서 같은 그림을 얼굴 쪽으로 가까이 잡았습니다. 자르는 네모는 원본 안에 있어야 합니다. 밖으로 나가면 그 자리가 검게 채워집니다. `tests/test_design.py`가 확인합니다.
- 원본이 300 × 300이라, 배율이 2인 화면에서 약 130px까지 선명합니다. 더 큰 그림이 필요하면 이것을 늘리지 말고 원본을 새로 받습니다.
- 그림을 다시 만들면 위 표의 SHA-256도 고칩니다.

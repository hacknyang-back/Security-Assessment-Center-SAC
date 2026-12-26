# 의존성 라이선스

2026-12-23에 설치된 패키지의 메타데이터에서 확인했습니다. 버전은 `requirements.lock`, `requirements-dev.lock`, `web/package-lock.json`에 해시와 함께 고정했습니다.

## 실행에 필요한 것

| 구분 | 패키지 | 라이선스 |
|---|---|---|
| Python | alembic, annotated-doc, annotated-types, anyio, argon2-cffi, argon2-cffi-bindings, fastapi, h11, lark, Mako, markdown-it-py, mdurl, pydantic, pydantic_core, python-hcl2, PyYAML, rich, SQLAlchemy, typing-inspection | MIT |
| Python | cffi | MIT-0 |
| Python | click, idna, MarkupSafe, pycparser, starlette, uvicorn | BSD-3-Clause |
| Python | Pygments | BSD-2-Clause |
| Python | bandit, opentelemetry-api, python-multipart, stevedore | Apache-2.0 |
| Python | dnspython | ISC |
| Python | regex | Apache-2.0 AND CNRI-Python |
| Python | typing_extensions | PSF-2.0 |
| 화면 | react, react-dom, scheduler | MIT |
| 화면 | HackNyang Shared Foundation(HSF) 1.3.0, 고치지 않고 복사(`web/public/hn`, LICENSE와 NOTICE 포함) | Apache-2.0 |

빌드한 화면에 묶이는 react, react-dom, scheduler의 라이선스 원문은 `web/public/THIRD_PARTY_LICENSES.txt`에 있고 빌드 결과에 함께 들어갑니다.

## 함께 넣은 자료(취약점 지식센터)

`prism/knowledge/`에 있습니다. 받은 곳, 시점, 이용 조건의 전체 내용은 [prism/knowledge/SOURCES.md](../prism/knowledge/SOURCES.md)에 있고, 넣어야 하는 문구는 지식센터 화면 아래에도 보입니다.

| 자료 | 조건 |
|---|---|
| CISA KEV | CC0 1.0 |
| CVE List, CWE, ATT&CK(MITRE) | 저작권 표시와 허가문을 함께 넣는 조건으로 자유 이용 |
| NVD(NIST) | 미국 정부 자료. "NVD API를 쓰지만 NVD가 보증하지 않는다"는 문구 표시 |
| GitHub Advisory Database | CC BY 4.0 |
| 해설 글과 원리를 보여 주는 코드(71개 카드) | 새로 씀. Apache-2.0 |
| 공개된 수정 내용을 짧게 줄인 코드(23개 카드) | 이 인용은 Prism의 Apache-2.0에 들어 있지 않고 각 프로젝트의 라이선스(Apache-2.0, MIT, BSD, PHP, OpenSSL, 퍼블릭 도메인)를 따름. GPL에서 온 것은 v0.6.0에서 모두 새로 쓴 예시로 바꿈 |

## 따로 내려받는 점검기(저장소와 배포물에 넣지 않음)

| 점검기 | 라이선스(해당 버전 태그의 LICENSE 파일에서 확인) |
|---|---|
| Gitleaks 8.30.1 | MIT |
| Trivy 0.77.0과 취약점 DB | Apache-2.0(코드). DB 안의 권고문은 각 출처의 조건을 따릅니다 |

## 개발할 때만 쓰는 것

- Python: certifi(MPL-2.0), greenlet(MIT AND PSF-2.0), httpcore·httpx(BSD-3-Clause), iniconfig·pluggy·pytest(MIT), packaging(Apache-2.0 OR BSD-2-Clause), playwright(Apache-2.0)
- 화면 빌드: Vite, TypeScript, @vitejs/plugin-react와 그 의존성. MIT 32개, Apache-2.0 23개, MPL-2.0 12개, ISC 1개, BSD-3-Clause 1개. 빌드 결과에는 들어가지 않습니다.

## Prism 자체

코드와 글은 [Apache License 2.0](../LICENSE)입니다. HackNyang 이름과 고양이 그림은 들어 있지 않습니다([이름과 그림](../BRAND.md)). 함께 넣은 다른 사람의 것은 [NOTICE](../NOTICE)에 모았습니다. 발행 문(`memory/gate.sh`)은 HackNyang Dev Kit의 것이고 같은 Apache-2.0입니다(`memory/LICENSE`).

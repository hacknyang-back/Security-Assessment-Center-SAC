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
| 화면 | react, react-dom, scheduler, cytoscape | MIT |
| 화면 | HackNyang Shared Foundation(HSF) 1.0.0, 고치지 않고 복사(`web/public/hn`, LICENSE와 NOTICE 포함) | Apache-2.0 |

빌드한 화면에 묶이는 react, react-dom, scheduler, cytoscape의 라이선스 원문은 `web/public/THIRD_PARTY_LICENSES.txt`에 있고 빌드 결과에 함께 들어갑니다.

## 따로 내려받는 점검기(저장소와 배포물에 넣지 않음)

| 점검기 | 라이선스(해당 버전 태그의 LICENSE 파일에서 확인) |
|---|---|
| Gitleaks 8.30.1 | MIT |
| Trivy 0.77.0과 취약점 DB | Apache-2.0(코드). DB 안의 권고문은 각 출처의 조건을 따릅니다 |

## 개발할 때만 쓰는 것

- Python: certifi(MPL-2.0), greenlet(MIT AND PSF-2.0), httpcore·httpx(BSD-3-Clause), iniconfig·pluggy·pytest(MIT), packaging(Apache-2.0 OR BSD-2-Clause), playwright(Apache-2.0)
- 화면 빌드: Vite, TypeScript, @vitejs/plugin-react와 그 의존성. MIT 32개, Apache-2.0 23개, MPL-2.0 12개, ISC 1개, BSD-3-Clause 1개. 빌드 결과에는 들어가지 않습니다.

Prism 자체의 라이선스는 아직 정하지 않았습니다. 저장소에 LICENSE 파일이 없습니다.

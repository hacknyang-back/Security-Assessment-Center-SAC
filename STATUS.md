# 진행 상태

| 단계 | 내용 | 상태 |
|---|---|---|
| 0 | 점검, 판정, 끝까지 이어지는 시험 | 끝 |
| 1 | 설치, 로그인, 프로젝트 넣기, 먼저 할 일 | 끝 |
| 2A | 전후 비교, 판정, Trust Center, 그래프, 보고서 | 끝(v0.1.0) |
| 2B | 다른 도구의 결과(SARIF), AI 의견(MCP), 고급 그래프, 백업과 복원 화면 | 개발 끝(`feat/2b-3b-3c`), 전체 시험 전 |
| 3A | 배포된 사이트, Docker 서버, 3티어 | 끝(v0.2.0). 실제 Docker와 인터넷 공개 사이트에서는 확인 전 |
| 지식센터 | 취약점 지식센터(해설 카드 100개, 기본 카드 1,793개, 점검 결과와 잇기) | 끝(v0.3.0) |
| 3B | AWS의 실제 설정을 읽기 전용으로 모아 보기, Terraform 선언과 비교 | 개발 끝(`feat/2b-3b-3c`), 전체 시험 전 |
| 3C | Kubernetes 클러스터와 네이버 클라우드의 실제 설정을 읽기 전용으로 모아 보기 | 개발 끝(`feat/2b-3b-3c`), 전체 시험 전 |
| 4 이후 | 고객 평가, 협업, 수업, 출시 | 시작 전 |

2B, 3B, 3C는 2026년 12월 24일에 저장소 주인이 모두 승인해 v0.4.0으로 묶습니다. 4 이후는 한 반에서 써 보고 정하며, 아직 승인되지 않았습니다.

## 다음에 할 일

1. [docs/TO_VERIFY.md](docs/TO_VERIFY.md)의 확인하지 못한 항목. 실제 Docker(이미지 A23, 서버 수집기)와 소유한 공개 사이트 한 곳, Windows 브라우저가 먼저입니다.
2. 그래프를 새 창에서 바로 열 때의 첫 표시 시간. 목표 1초를 넘습니다([docs/VERIFICATION.md](docs/VERIFICATION.md)).
3. Prism 자체의 라이선스 결정. 지식센터의 수정 코드 인용 가운데 GPL 프로젝트의 것이 있어 함께 살핍니다([prism/knowledge/SOURCES.md](prism/knowledge/SOURCES.md)).
4. 지식센터 자료의 갱신과, 기본 카드의 한국어 요약을 사람이 읽어 보기.

## 개발을 이어서 하는 방법

```bash
python3.12 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-dev.lock
(cd web && npm ci --ignore-scripts && npm run build)
.venv/bin/python -m prism tools install && .venv/bin/python -m prism tools db   # 약 2.1GB
.venv/bin/playwright install chromium-headless-shell
.venv/bin/python -m pytest tests
```

판정 규칙을 바꾸기 전에 [docs/CONTRACT.md](docs/CONTRACT.md)와 [docs/DECISIONS.md](docs/DECISIONS.md)를 읽으세요. 아래는 판정 엔진이 지켜야 하는 요구이며 `tests/test_judge.py`, `tests/test_review.py`, `tests/test_release.py`가 확인합니다. 시험의 기대값을 낮춰 통과시키지 않습니다.

1. 관측 시각, 반입 시각, 판정 시점을 구분해 나중에 들어온 기록이 지난 판정을 바꾸지 않는다.
2. 재검증의 시간 초과, 중단, 실행 실패를 실제 요건 미충족과 구분한다.
3. 관련 없는 교체 기록과 다른 대상의 재검증이 판정에 영향을 주지 않는다.
4. 존재하지 않는 근거 참조와 다른 프로젝트·범위의 근거로는 자동 완료하지 않는다.
5. 같은 시각의 서로 다른 시간대 표기를 같은 시각으로 본다.
6. 이미지 식별자의 종류가 달라 비교할 수 없는 경우와 실제로 다른 경우를 구분한다.
7. 참고 판정 코드와 다르게 정한 점을 기록하고, 틀린 완료 방지와 자료 보호를 우선한다.
8. 비밀값 0건은 "찾은 노출 없음"으로 점검 범위, 탐지 한계와 함께 보이고 조치 완료와 구분한다.
9. 오탐 처리의 건수, 이유, 처리자, 시각을 남긴다. 중요 인증정보로 의심되는 값은 다른 사람의 검토가 있어야 한다. 인증정보가 유효한지는 시험하지 않는다.

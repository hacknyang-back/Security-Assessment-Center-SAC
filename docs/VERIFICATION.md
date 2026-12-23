# 검증 기록

v0.3.0, 2026-12-23, 클라우드 컨테이너(Ubuntu 24.04.5, Python 3.12.3, Node 22.24.0), Gitleaks 8.30.1, Trivy 0.77.0(DB 2026-12-23 07:13 UTC), Bandit 1.9.4.
v0.2.0까지는 개발 VM(Ubuntu 24.04.5, Node 24.24.0)에서 확인했습니다. v0.3.0은 그 VM에서 실행하지 않았습니다.
시험 자료는 모두 가짜 값이고 외부 시스템은 점검하지 않았습니다. 사이트 외부 확인은 같은 컴퓨터의 루프백에 프로세스로 띄운 가상 3티어에만 했습니다.

## 다시 실행하는 방법

```bash
.venv/bin/python -m pytest tests                       # 전체(브라우저 포함, 약 11~14분)
.venv/bin/python tests/run_chain_product.py ~/.local/share/prism/tools/gitleaks-8.30.1/gitleaks
.venv/bin/python tests/offline.py .venv/bin/python -m pytest tests/test_e2e.py tests/test_browser.py -k "shop or lesson or knowledge"
.venv/bin/python prism/knowledge/tools/validate.py      # 지식센터 자료의 형식과 규칙
.venv/bin/python -m tests.perf                         # 성능(다른 작업이 없을 때)
PRISM_SHOTS=/tmp/shots .venv/bin/python -m pytest tests/test_browser.py   # 화면 저장
```

## 마지막 실행 결과

| 시험 | 결과 |
|---|---|
| `pytest tests` | 513개 모두 통과(2분 40초, 일반 사용자로 네 묶음을 동시에 실행). v0.2.0의 500개와 새 시험 13개. 앞의 500개는 화면 크기 시험에 새 화면 다섯 개를 더한 것 말고는 바꾸지 않았습니다 |
| `run_chain_product.py` | 24개 모두 PASS(3.3의 18개 상황, 망가뜨린 판정기 5개, 원문 비밀값 없음) |
| 인터넷을 막은 실행(`offline.py`) | 4개 모두 통과(1분 12초). 지식센터도 포함 |
| `validate.py` | 해설 카드 100개, 기본 카드 1,793개, 오류 0개, 주의 0개 |

첫 실행에서는 두 개가 실패했습니다. 하나는 시험용 사용자가 읽을 수 없는 인증서 경로가 환경 변수에 있어서였고, 하나는 데이터베이스 포트를 함께 쓰는 두 시험을 동시에 돌려서였습니다. 제품과 시험은 고치지 않고 실행 환경을 바로잡아 513개를 처음부터 다시 실행했습니다.

v0.1.0과 v0.2.0은 독립 검토를 두 번씩 받았고 커밋할 때마다 보안 검토를 받았습니다. 나온 결함은 실패하는 시험으로 재현한 뒤 고쳤고, 그 시험은 `tests/test_review.py`와 `tests/test_release.py`(v0.1.0), `tests/test_live_review.py`(v0.2.0)에 있습니다. v0.3.0은 만든 쪽에서 다시 읽어 보았을 뿐 독립 검토를 받지 않았습니다. v0.2.0의 화면과 문서에 대한 작은 지적 일부는 자동 시험 없이 고쳤습니다.

## A01~A28

| 항목 | 결과 | 근거 |
|---|---|---|
| A01 범위 없음 | PASS | `test_a01_no_scope_is_undefined` |
| A02 T1→T2→T3 | PASS | `test_lesson_matches_expected`, `test_a02_a03_lesson_flow_over_api`, 브라우저 `test_lesson_in_browser` |
| A03 같은 자료 다시 반입 | PASS | `test_a02_a03_lesson_flow_over_api`, `test_old_record_uploaded_later_does_not_roll_back_current_state` |
| A04 서버 누락, 같은 IP | PASS | `test_same_address_services_are_not_merged_and_missing_server_is_named` |
| A05 실행 실패·중단·조건 불일치 | PASS | `test_verify_run_problems_are_not_fail`, `test_scan_run_problems_have_distinct_reasons` |
| A06 내용 충돌, 근거 없는 PASS | PASS | `test_a06_conflict_is_kept_and_withdrawal_resolves`, `test_same_id_conflict_is_preserved_and_blocks`, 브라우저 충돌·제외 |
| A07 다른 프로젝트, 읽기 전용 | PASS | `test_a07_every_route_checks_membership`(모든 경로를 자동으로 순회), `test_a07_same_ids_do_not_cross_projects`, 브라우저 읽기 전용 |
| A08 범위 새 버전 | PASS | `test_a08_new_scope_keeps_old_judgment`, `test_past_time_uses_scope_of_that_time` |
| A09 잘못된 입력, 취소, 강제 종료 | PASS | `test_a09_*` 4개, `test_kill_during_import_leaves_no_half_import`(반영 중 프로세스를 죽임) |
| A10 재시작(2A) | PASS | `test_shop_full_story`, 브라우저 재시작. 백업·되돌리기는 아래 |
| A11 비밀값 모양의 가짜 문자열(2A) | PASS | `test_shop_full_story`(DB·로그·화면·보고서에서 원문 검색), `test_raw_secret_in_import_is_never_stored`, `test_csv_export_neutralizes_formulas_and_report_is_masked` |
| A12 인터넷 없는 실행 | PASS | `tests/offline.py`로 외부 TCP를 막고 3.1~3.3을 끝까지 실행 |
| A13 이전 배포를 근거로 한 새 검증 | PASS | `test_new_verify_based_on_previous_deploy_keeps_past_and_holds_now` |
| A14 근거 바꿔치기, 교체 확인 제거 | PASS | `test_lesson_swapped_servers_are_blocked`, `test_lesson_removed_rotation_only_affects_c2_c6` |
| A15 make_shop.sh | PASS | `test_a15_matches_expected_scan`, `test_a15_table_and_tasks` |
| A16 다시 만든 이미지 재점검 | PASS | `test_a16_rebuilt_image_rescan`, `test_rescan_marks_verified_or_incomparable`. 이미지는 합성 docker save 파일 |
| A17 점검기·DB 문제 | PASS | `test_a17_*` 3개 |
| A18 악의적 대상 | PASS | `test_a18_malicious_repo`, `test_a18_zip_bomb_and_paths`, `test_gitattributes_cannot_hide_secrets`, `test_scanned_repo_cannot_read_another_repo` |
| A19 진술만으로 모두 PASS | PASS | `test_statement_only_never_passes`, `test_statement_rows_never_become_tool_grade` |
| A20, A21 | 범위 밖 | Phase 2B |
| A22 3.3의 18개 상황 | PASS | `test_a22_chain_with_product_judge`, 망가뜨린 판정기 5개도 잡아냄 |
| A23 실제 Docker 29 이미지 | **NOT TESTED** | 이 VM에 Docker가 없고 sudo를 쓰지 않음. 합성 docker save·OCI 이미지로는 지운 비밀값과 만든 단계를 찾음 |
| A24 config와 index가 다른 같은 이미지 | PASS | `test_config_and_index_differ_but_same_image`, `test_a24_a28_oci_image_identity`. 합성 이미지 |
| A25 인증정보는 PASS, 취약점은 열림 | PASS | `test_a25_credential_ready_while_critical_vuln_open` |
| A26 선언과 운영 관측이 다름 | PASS | `test_declared_and_observed_are_both_shown` |
| A27 .git 없는 zip, 지원하지 않는 언어 | PASS | `test_a27_zip_without_git_and_other_language` |
| A28 가려진 외부 결과 | PASS | `test_a28_masked_external_secret_identity_unknown` |

## 배포된 사이트, 서버, 3티어(Phase 3A)

| 로드맵 | 확인한 것 | 시험 |
|---|---|---|
| 3.1 ① 승인 기록 | 칸 10개를 하나씩 비우거나 틀리게 하면 모두 거부하고 사이트에 아무것도 보내지 않음. 저장한 승인이 나중에 끝나거나 바뀌어도 거부. 앞 버전으로는 시작하지 못함 | `test_every_missing_field_is_refused`, `test_wrong_approval_is_refused`, `test_stored_approval_is_checked_again_at_run_time`, `test_new_version_new_token_and_only_the_latest_runs` |
| 3.1 ② 소유 확인 | 파일이 없음, 값이 다름, 다른 주소로 보냄, 무응답, 모든 주소에 같은 화면을 주는 사이트를 거부. 요청 한 번 뒤에 멈춤. 점검할 때마다 다시 봄. DNS TXT는 루프백 DNS로 확인 | `test_wrong_ownership_stops_after_one_request`, `test_spa_cannot_pass_ownership`, `test_ownership_is_checked_every_time`, `test_dns_txt_ownership` |
| 3.1 ③ 사업자 정책 | 네이버와 그 밖의 사업자는 협의 기록, AWS는 허용 서비스나 협의 기록이 없으면 거부. 확인 표시는 매번 필요 | `test_provider_policy_needs_a_record`, `test_policy_must_be_confirmed_every_time` |
| 3.1 ④ 주소 안전 | 메타데이터·링크 로컬 주소는 승인해도 거부. 내부망은 적은 IP만. IPv6에 싸인 주소와 숫자로 바꿔 적은 주소도 거부. 이름이 나중에 다른 IP로 바뀌어도 처음 IP에만 연결 | `test_forbidden_addresses_are_refused_even_if_approved`, `test_private_addresses_need_their_own_approval`, `test_encoded_metadata_address_is_refused`, `test_address_is_pinned` |
| 3.2 한도 | 한도에서 멈추고 나머지는 확인 못 함. 1초 간격, 오류 세 번에 멈춤, 취소, 끝없이 느린 서버, 점검 중 승인 만료 | `test_request_limit_leaves_the_rest_unknown`, `test_three_errors_in_a_row_stop`, `test_cancel_and_slow_server`, `test_approval_that_ends_while_running` |
| 3.2 결과 | 가상 상점에서 심어 둔 문제를 찾고, 받은 내용과 쿠키 값이 DB에 없음 | `test_virtual_shop_shows_what_is_exposed`, `test_run_from_approval_to_tiers` |
| 수집기 | 명령 세 개만 실행하고 환경 변수 값, 라벨, 실행 인자가 결과에 없음. 손댄 파일 21가지를 모두 거부 | `test_collector_runs_three_read_only_commands_and_keeps_no_values`, `test_tampered_host_file_is_refused` |
| 3.3 비교 | 선언, 외부, 서버가 서로 다른 곳을 찾음. 비어 있거나 읽지 못한 칸은 "확인 안 함"과 "확인 못 함" | `test_differences_between_declared_external_and_server`, `test_empty_project_says_not_checked`, `test_unknown_parts_do_not_look_fine` |
| 올리기 | v0.1.0의 데이터베이스에 자료가 있는 채로 올려도 남아 있음 | `test_upgrade_from_v010_keeps_data`, 아래 설치 확인 |

수집기 시험의 `docker`와 `ss`는 정해진 답을 하는 가짜 명령입니다. 실제로는 Docker가 없는 이 VM에서만 실행했습니다(`test_collector_runs_for_real_on_this_machine`).

## 취약점 지식센터(v0.3.0)

| 확인한 것 | 시험 |
|---|---|
| 모든 카드가 열리고 목록, 상세, 월별 자료가 서로 맞음. 이상한 이름으로는 다른 파일을 읽지 못함. 로그인해야 보임 | `tests/test_knowledge.py` |
| 점검에서 나온 CVE가 카드에 이어지고, 판정과 발견의 순서와 상태는 그대로임 | `tests/test_knowledge.py` |
| 점수가 없으면 "점수 없음", 기본 카드에는 해설이 없다는 안내 | `test_knowledge_center_in_browser` |
| 예제 쇼핑몰을 실제 Trivy로 점검해 발견 180건 가운데 16건이 카드로 이어짐(Log4Shell, Struts, Spring4Shell, Rapid Reset 등) | 직접 실행 |
| 배포 파일 v0.2.0으로 점검한 자료를 v0.3.0으로 열면 발견 180건이 그대로 있고 16건에 카드가 이어짐. 다시 v0.2.0으로 되돌려도 열림 | 직접 실행 |
| `update.py --check`: GitHub의 KEV 목록 1,863개와 비교해 새것 0, 바뀐 것 0, 빠진 것 0 | 직접 실행 |

확인하지 못한 것: `update.py`가 CISA 누리집과 NVD API에서 바로 받는 것(개발 환경에서 막힘). 카드의 한국어 요약은 AI가 옮기고 스크립트로 원본과 대조했으며, 사람이 모두 읽지는 않았습니다.

## 브라우저

Chromium(headless)으로 실제 서버를 새로 설치해 확인했습니다. 콘솔 오류·경고나 외부 요청이 하나라도 있으면 실패합니다.

| 시험 | 내용 |
|---|---|
| `test_shop_in_browser` | 3.1 점검, 업로드와 결과 비교, 재시작, 재점검 비교, 3.3 정상 → 되돌아감 → 정상, 그래프 app-b, 시점 비교, 보고서 |
| `test_lesson_in_browser` | 3.2 T1~T3, 승인 당시 자료, CSV 중복 |
| `test_review_roles_cancel_and_conflict_in_browser` | 오탐 별도 검토, 위험 수용, 읽기 전용, 점검 취소, 서버 목록, 충돌한 기록 제외 |
| `test_sizes_themes_and_keyboard` | 1440×900, 1366×768, 1920×1080, 1024, 390px × 두 테마 × 19개 화면의 가로 넘침, 키보드 포커스 |
| `test_knowledge_center_in_browser` | 목록 → 찾기 → 해설 카드 → 공격 흐름 한 단계씩 → 뒤로 가면 찾던 자리 → 기본 카드 → 점검 결과와 발견에서 카드로, 실제 공격에 쓰인 것만 보기 |
| `test_three_tiers_from_scan_to_revoked_approval` | 점검 → 서버 자료 미리보기와 저장 → 계층 정하기 → 내부망을 승인하지 않아 시작 안 함 → 새 승인 → 소유 확인 → 외부 확인(조회가 한 번 끊김) → 비교 → 승인 취소, 자료가 채워진 세 화면의 크기와 테마 |

확인하지 않은 것: Windows의 실제 브라우저와 SSH 터널, Firefox·Safari, 화면 읽기 프로그램.

## 백업과 되돌리기 실습

README의 명령을 임시 데이터 폴더에서 실행했습니다. 백업 뒤에 자료를 더 넣고 되돌렸더니 범위, 기록, 반입, 발견, 판정, 결정, 그래프가 백업 전과 같았습니다.
되돌린 뒤 다시 점검한 비밀값 3개의 지문이 예전과 같아 발견 29건이 새로 늘지 않았습니다.

## 성능

### 취약점 지식센터(v0.3.0)

클라우드 컨테이너, Intel Xeon 2.10GHz 논리 CPU 4개, RAM 16GB, 서버와 브라우저가 같은 컴퓨터. 개발 VM보다 빠른 환경이므로 아래 표와 바로 비교할 수 없습니다.

| 측정 | 횟수 | 평균 | p95 |
|---|---|---|---|
| 목록 API(1,893개, 0.88MB, 압축해서 0.14MB) | 50 | 6.4ms | 7.0ms |
| 카드 하나 API | 200 | 4.0ms | 4.6ms |
| 새 창에서 바로 열기(캐시 없음) | 20 | 517ms | 531ms |
| 앱 안에서 이동 | 20 | 53ms | 66ms |
| 1,893개에서 찾기 | 60 | 18ms | 40ms |

- 카드를 600번 여닫는 동안 자바스크립트 메모리는 5.6MB에서 6.2, 6.4, 6.5MB로 늘어나는 폭이 줄었고, DOM(5,216개)과 이벤트(373개)는 그대로였습니다.
- 서버 메모리는 105MB였습니다. 같은 환경에서 v0.2.0은 재지 않았습니다.
- 지식센터 화면의 코드는 이 화면을 열 때만 받습니다.

### 그 밖의 화면(v0.2.0까지, 개발 VM)

AMD Ryzen 5 3600의 가상 CPU 2개, RAM 3.8GB, GPU 없음. 측정 중 데스크톱(gnome-shell)이 CPU 하나의 절반 정도를 계속 썼습니다. 합성 자료이며 서버와 브라우저가 같은 VM에 있습니다.

| 측정 | 횟수 | 평균 | p95 | 목표 | 판단 |
|---|---|---|---|---|---|
| 자산 100개 첫 페이지 / 검색 | 200 | 12.6 / 12.9ms | 17.1 / 18.5ms | | |
| 자산 1,000개 첫 페이지 / 검색 | 200 | 12.8 / 13.7ms | 18.2 / 18.2ms | | |
| 자산 5,000개 첫 페이지 / 검색 | 200 | 14.4 / 16.4ms | 19.9 / 21.2ms | p95 300ms | 충족 |
| 3티어 비교 API(서버 20대, 컨테이너 400개, 선언 200개) | 30 | 83.6ms | 155.1ms | | |
| 3티어 비교 화면 이동(같은 자료) | 10 | 1,071ms | 1,889ms | | 컨테이너 몇 개인 보통 구성은 재지 않음 |
| 그래프 API(노드 94, 연결 111, 묶음 35) | 50 | 27.4ms | 33.3ms | | |
| 그래프 첫 표시, 앱 안에서 이동 | 20 | 620ms | 713ms | 1초 | 충족(VM이 바쁠 때는 미달) |
| 그래프 첫 표시, 새 창에서 바로 열기(캐시 없음) | 20 | 2,247ms | 2,602ms | 1초 | **미달** |

- 3티어 비교는 v0.2.0에서 쟀고, 나머지는 v0.1.0에서 잰 값입니다. 그 뒤로 해당 화면과 API를 바꾸지 않아 다시 재지 않았습니다.
- API는 서버를 띄운 뒤 같은 연결로 반복해 잰 값이라 운영체제 파일 캐시가 찬 상태입니다. 서버 메모리는 91MB였습니다.
- 같은 날 VM이 바쁠 때 잰 값은 그래프 앱 안 이동 평균 1,226ms(최대 2,867ms), 새 창 평균 5,011ms였습니다. 표에는 마지막에 잰 값을 적었습니다.
- 20번 잰 값의 p95는 사실상 최댓값입니다.
- 처음에는 그래프 라이브러리의 화면 맞춤 계산이 약 0.8초를 써서 새 창 기준 평균 3.1초였습니다. 이 계산을 바꿨고, 남은 시간은 앱 구동, 글꼴(2MB), 첫 그리기에 나뉘어 있습니다.

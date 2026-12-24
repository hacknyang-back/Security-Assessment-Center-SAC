# 검증 기록

v0.4.0, 2026-12-24, 개발 VM(Ubuntu 24.04.5, Python 3.12.3, Node 24.24.0), Gitleaks 8.30.1, Trivy 0.77.0, Bandit 1.9.4.
시험 자료는 모두 가짜 값이고 외부 시스템은 점검하지 않았습니다. 사이트 외부 확인은 같은 컴퓨터의 루프백에 띄운 가상 3티어에만 했습니다.
진짜 클라우드 계정과 클러스터, 유료 API에는 연결하지 않았습니다. 공식 명령을 이 컴퓨터 안의 가짜 서버에 붙여 확인했습니다.

## 다시 실행하는 방법

```bash
.venv/bin/python -m pytest tests                       # 전체(브라우저 포함, 12~14분. 다른 작업으로 바쁘면 40분)
.venv/bin/python tests/run_chain_product.py ~/.local/share/prism/tools/gitleaks-8.30.1/gitleaks
.venv/bin/python tests/offline.py .venv/bin/python -m pytest tests/test_e2e.py tests/test_browser.py -k "shop or lesson or knowledge"
.venv/bin/python prism/knowledge/tools/validate.py      # 지식센터 자료의 형식과 규칙
.venv/bin/python -m tests.perf                         # 성능(다른 작업이 없을 때)
PRISM_SHOTS=/tmp/shots .venv/bin/python -m pytest tests/test_browser.py   # 화면 저장
```

## 마지막 실행 결과

| 시험 | 결과 |
|---|---|
| `pytest tests` | 767개 모두 통과(49분 9초. 다른 작업이 함께 돌아 평소보다 오래 걸림). v0.3.0의 513개와 새 시험 254개. 앞의 시험은 그래프를 새로 그리면서 화면에서 노드를 찾는 방법과, 크기를 확인하는 화면 세 개를 더한 것만 바꿨습니다 |
| `run_chain_product.py` | 24개 모두 PASS(3.3의 18개 상황, 망가뜨린 판정기 5개, 원문 비밀값 없음) |
| 인터넷을 막은 실행(`offline.py`) | 4개 모두 통과(4분 35초). 지식센터도 포함 |
| `validate.py` | 해설 카드 100개, 기본 카드 1,793개, 오류 0개, 주의 0개 |

전체 시험은 두 번 끝까지 했습니다. 첫 번째에서 `test_stop_ends_a_running_scan_and_leaves_no_copy` 하나가 실패했습니다. 서버는 1초 안에 멈췄지만, 멈추라는 명령이 쓰지도 않는 부품까지 불러오느라 바쁜 VM에서 15.6초가 걸렸습니다(기준 10초). 기준은 그대로 두고, 명령이 필요한 것만 불러오게 고쳤습니다. 표의 결과는 검토에서 나온 것까지 모두 고친 뒤(`a94e711`) 처음부터 다시 한 것입니다.

모든 버전에서 나온 결함은 실패하는 시험으로 재현한 뒤 고쳤습니다. v0.4.0에서 찾고 고친 것은 아래 "고친 약점"에 있습니다. v0.3.0(지식센터)은 독립 검토를 받지 않았습니다.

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
| A10 재시작, 백업과 복원 | PASS | `test_shop_full_story`, 브라우저 재시작, `test_a10_restore_is_a_separate_identical_project`, 브라우저 `test_backup_and_restore`. 폴더째 되돌리기는 아래 |
| A11 비밀값 모양의 가짜 문자열 | PASS | `test_a11_no_secret_values_or_fingerprints_leave`(AI로 넘어가는 내용), `test_shop_full_story`(DB·로그·화면·보고서에서 원문 검색), `test_raw_secret_in_import_is_never_stored`, `test_csv_export_neutralizes_formulas_and_report_is_masked` |
| A12 인터넷 없는 실행 | PASS | `tests/offline.py`로 외부 TCP를 막고 3.1~3.3을 끝까지 실행 |
| A13 이전 배포를 근거로 한 새 검증 | PASS | `test_new_verify_based_on_previous_deploy_keeps_past_and_holds_now` |
| A14 근거 바꿔치기, 교체 확인 제거 | PASS | `test_lesson_swapped_servers_are_blocked`, `test_lesson_removed_rotation_only_affects_c2_c6` |
| A15 make_shop.sh | PASS | `test_a15_matches_expected_scan`, `test_a15_table_and_tasks` |
| A16 다시 만든 이미지 재점검 | PASS | `test_a16_rebuilt_image_rescan`, `test_rescan_marks_verified_or_incomparable`. 이미지는 합성 docker save 파일 |
| A17 점검기·DB 문제 | PASS | `test_a17_*` 3개 |
| A18 악의적 대상 | PASS | `test_a18_malicious_repo`, `test_a18_zip_bomb_and_paths`, `test_gitattributes_cannot_hide_secrets`, `test_scanned_repo_cannot_read_another_repo` |
| A19 진술만으로 모두 PASS | PASS | `test_statement_only_never_passes`, `test_statement_rows_never_become_tool_grade` |
| A20 다른 도구의 결과(SARIF) | PASS | `test_a20_*` 5개: 같은 파일 두 번, 망가진 파일, 한도, 메모리를 부풀리는 파일, 엉뚱한 형식 |
| A21 AI 연결(MCP) | PASS | `test_a21_*` 3개: 끝난 연결, 다른 프로젝트와 상태 바꾸기 거부, 자료 속 지시문. 연결 시험은 진짜 AI 없이 했음 |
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

## 다른 도구의 결과, AI 의견, 백업, 그래프(v0.4.0, 2B)

| 확인한 것 | 시험 |
|---|---|
| Cloudflare security-audit 스킬이 만드는 모양의 파일을 미리 보고 넣음. 같은 문제를 묶고, 다시 넣으면 처음 나옴·남아 있음·다시 나옴·없어짐·확인 못 함으로 나눔 | `test_cloudflare_shape_preview_then_save`, `test_compare_new_remains_gone_back` |
| 도구가 중간에 멈춘 결과나 "고쳤다"는 말만으로 해결로 보지 않음 | `test_fixed_or_failed_is_not_called_ready`, `test_incomplete_run_does_not_reset_the_comparison` |
| 사람이 확인하기 전에는 먼저 할 일과 판정이 그대로임 | `test_only_confirmed_results_reach_the_todo_list`, `test_opinion_changes_nothing_until_a_person_acts` |
| 잘못 넣은 파일을 제외하면 앞 상태로 돌아감 | `test_withdrawing_a_wrong_file_restores_what_it_changed` |
| 파일 원본, 코드 조각, 비밀값이 DB에 없음. 자르기 전에 가림 | `test_secrets_and_snippets_are_not_kept`, `test_a_secret_is_masked_before_the_text_is_cut` |
| AI 연결은 꺼져 있고, 동의해야 켜지고, 이 컴퓨터의 프로그램만 쓸 수 있음 | `test_off_by_default_and_needs_consent`, `test_only_programs_on_this_computer` |
| 복원한 프로젝트의 판정이 백업 때와 같음. 계정, 지문 키, 연결 열쇠가 파일에 없음 | `test_a10_restore_is_a_separate_identical_project`, `test_no_accounts_keys_tokens_in_the_file` |
| 고치거나 망가뜨린 백업, 아주 작게 압축한 큰 백업은 거부하고 아무것도 남기지 않음 | `test_changed_backup_is_refused_and_leaves_nothing`, `test_compressed_bomb_is_refused`, `test_huge_and_parallel_restores_are_refused` |

- 진짜 Claude Code 2.1.357에 연결 주소를 등록해 "Connected"가 되는 것까지 봤습니다. AI를 부르지는 않았습니다.
- 백업 파일의 칸 하나를 아무 값으로 바꿔 복원한 뒤 모든 화면을 여는 시험을 423번 했습니다. 복원된 71번에서 열리지 않는 화면은 없었습니다. 이 시험은 저장소에 넣지 않았습니다(8분).

## 클라우드와 클러스터(v0.4.0, 3B·3C)

| 확인한 것 | 시험 |
|---|---|
| 수집기가 부르는 명령은 정해진 읽기뿐이고, 정책의 권한과 하나씩 맞음 | `test_collector_reads_only_and_keeps_no_secrets`, `test_collector_code_has_no_other_way_out`, `test_policy_allows_exactly_what_the_collector_calls`, `test_kubernetes_and_naver_policies_only_read` |
| 접속 정보, 계정 번호, IP, 환경 변수 값이 결과에 없음 | 위 시험과 `test_names_do_not_carry_addresses_or_tokens` |
| 심어 둔 문제를 찾고, 정상인 것은 문제로 적지 않음 | `test_problems_and_what_is_fine`, `test_kubernetes_from_collector_to_problems`, `test_naver_cloud_from_collector_to_problems` |
| 권한이 없거나, 읽다 말았거나, 너무 많아 다 못 본 것을 "문제 없음"이나 "고쳐짐"이라고 하지 않음 | `test_what_cannot_be_read_is_not_called_clean`, `test_cut_report_is_never_ready`, `test_unread_is_not_ready`, `test_kubernetes_not_reachable_or_half_read`, `test_naver_cloud_half_read` |
| 고친 뒤 다시 올리면 문제마다 결과가 나옴. 순서를 바꿔 올려도 같음 | `test_fixed_remains_new_and_not_seen`, `test_order_of_upload_does_not_matter_and_regions_are_apart` |
| Terraform에 적은 것과 실제의 차이 | `test_a_declared_and_real_side_by_side`, `test_unsure_names_and_unread_declarations_are_not_called_drift` |
| 손댄 파일과 남의 프로젝트는 거부 | `test_changed_file_is_refused_without_echo`, `test_other_files_and_people_are_refused` |

공식 명령을 이 컴퓨터 안의 가짜 서버에 붙여 직접 실행한 것:

| 명령 | 가짜 서버 | 본 것 |
|---|---|---|
| AWS CLI 1.46.3 | moto 5.2.7 | 읽기 명령 12개가 모두 읽히고 결과에 접속 정보와 계정 번호 전체가 없음 |
| kubectl 1.38.0 | 직접 만든 목록 전용 API | `GET` 요청만 보내고 Secret과 ConfigMap을 요청하지 않음. Deployment를 읽을 권한이 없으면 "다 보지 못함"으로 남음 |
| ncloud CLI 1.1.31 | 직접 만든 조회 전용 API | 조회 7개만 부름. 틀린 키와 권한 없음을 구별할 수 없음 |

## 고친 약점(v0.4.0)

개발하면서 네 가지 방법으로 찾았습니다. 날짜는 모두 2026-12-24입니다.

- **자동 보안 검토**: 커밋하거나 push할 때마다 Claude Code의 security-guidance 플러그인이 바뀐 코드를 읽습니다.
- **독립 검토**: 개발이 끝난 뒤 이 코드를 만들지 않은 AI 검토자 둘에게 맡겼습니다. 하나는 정확성, 하나는 보안을 봤고 문제마다 재현하는 방법을 받았습니다.
- **시험**과 **직접 다시 읽기**.

### 보안

| 찾은 방법 | 무엇이 문제였나 | 어떻게 고쳤나 |
|---|---|---|
| 자동 검토 | 고친 백업에 파일 위치를 적으면, 다시 백업할 때 다른 파일이 딸려 나올 수 있었음 | 위치는 서버가 정한 이름만 쓰고 백업의 값은 받지 않음. `test_export_reads_only_its_own_files` |
| 자동 검토 | 숫자가 아닌 값(NaN)이나 깨진 글자를 저장하면 그 화면이 계속 열리지 않았음(예전 버전에도 있었음) | 저장하기 전에 거부 |
| 자동 검토 | 사람 눈에 안 보이는 문자로 AI에게만 보이는 지시를 숨길 수 있었음 | 목록 대신 유니코드 분류로 지움. `test_hidden_characters_never_reach_the_ai` |
| 자동 검토 | 너무 많아 앞부분만 읽은 클라우드 자료가 "검토 가능"으로 보였음 | "확인 못 함"으로 셈. `test_cut_report_is_never_ready` |
| 자동 검토 | 이름이 같은 DB가 있으면 선언에 없는 보안 그룹을 빠뜨렸음 | 종류와 이름을 함께 견줌. `test_undeclared_group_with_a_databases_name_is_still_shown` |
| 자동 검토 | 두 번째 네트워크에 붙은 공인 주소를 보지 못했음 | 모든 네트워크를 봄. `test_public_address_on_any_interface` |
| 자동 검토 | 백업 속의 서버·클라우드 자료가 파일로 올릴 때의 검사를 다 거치지 않았음(두 번 지적) | 같은 검사를 거친 칸만 저장. `test_server_report_in_a_backup_passes_the_same_check` |
| 자동 검토 | AWS 자료의 방화벽 칸이 비어 있으면 화면이 멈췄음 | 받지 않음 |
| 자동 검토 | Kubernetes 자료의 이미지 이름에 계정 번호가 들어 있었음 | 쓰지 않는 칸이라 모으지 않음 |
| 자동 검토 | 모든 주소를 허용하는 네트워크 정책을 막는 정책으로 셌음. 이름으로 적은 포트를 보지 못했음 | 출발지와 포트를 따짐. `test_policy_that_allows_everything_is_not_a_guard`, `test_named_port_is_read_from_the_pods` |
| 독립 검토 | 아주 긴 글에서 비밀값을 찾는 식이 오래 걸려 서버가 멈췄음. 읽기만 하는 AI 연결로도 가능했음(보고서의 같은 식은 예전 버전에도 있었음) | 식을 바꿔 6만 자를 0.1초에 처리. `test_long_refused_call_does_not_hold_the_server` |
| 독립 검토 | 고친 백업이 검사를 지나 저장된 뒤 화면을 멈추게 할 수 있었음 | 화면이 쓰는 칸마다 형식을 확인. `test_changed_backup_is_refused_and_leaves_nothing` |
| 독립 검토 | 긴 글을 먼저 자르고 가려서, 자른 자리의 비밀값 앞부분이 남았음. 공백이 든 비밀번호도 다 가리지 못했음 | 가린 뒤에 자름. 가리는 모양을 늘림. `test_a_secret_is_masked_before_the_text_is_cut` |
| 독립 검토 | 작은 백업 파일이 메모리를 다 쓸 수 있었음 | 값과 줄의 개수를 먼저 세고, 한 번에 하나만 복원. `test_huge_and_parallel_restores_are_refused` |
| 독립 검토 | 복원하는 동안 다른 사람이 저장하지 못했음 | 메모리에서 먼저 확인하고 저장만 짧게 함. `test_other_people_can_save_while_a_backup_is_checked` |
| 독립 검토 | 하나도 읽지 못한 클라우드 자료가 "검토 가능"이었음 | "확인 못 함"으로 셈. `test_unread_is_not_ready` |
| 독립 검토 | 자원 이름에 적힌 IP와 토큰이 그대로 남았음. 비밀값으로 보이는 환경 변수 이름 일부를 놓쳤음 | 이름도 가림. `test_names_do_not_carry_addresses_or_tokens`, `test_which_environment_variables_look_secret` |
| 독립 검토 | 소유자에서 빠졌다가 돌아오면 예전 AI 연결 열쇠가 다시 살아났음 | 빠질 때 완전히 끊음. `test_old_token_stays_dead_when_the_owner_comes_back` |
| 독립 검토 | 결과 파일을 여러 개 동시에 올리면 메모리를 다 쓸 수 있었음 | 한 번에 하나만 읽음 |
| 자동 검토 | 같은 번호의 기록을 늘린 백업으로 원본 파일 하나를 여러 번 쓰게 할 수 있었음 | 번호가 겹치면 거부. `test_one_original_file_is_written_once` |
| 자동 검토 | 다른 도구의 결과에서 파일 위치가 `https://사용자:비밀/번호@...`이면 비밀번호가 나뉘어 가려지지 않았음 | 폴더로 나누기 전에 가림. `test_secrets_in_file_places_are_masked` |
| 자동 검토 | 다시 열린 문제를 만든 파일을 제외하면, 그 뒤의 파일에도 있는 문제가 "고침"으로 돌아갔음 | 뒤의 파일도 보고, 있으면 연 채로 둠. `test_withdrawing_one_file_does_not_hide_what_a_later_file_shows` |
| 다시 읽기 | 파일 목록만 아주 긴 zip은 여는 것만으로 메모리를 993MB 썼음(예전 버전의 소스 zip에도 있었음) | 목록의 크기를 먼저 봄. 124MB. `test_zip_with_an_endless_list_is_not_opened` |

### 정확성

독립 검토가 24건을 찾았고 모두 고쳤습니다. 이 제품에서 가장 나쁜 실수는 **고쳐지지 않은 것을 고쳐졌다고 하는 것**이라, 그런 것부터 적습니다.

- 끝까지 돌지 못한 도구의 결과나 "고쳤다"는 말만 있는 것을 해결로 봤습니다. 다음 결과에서 없어진 것을 본 뒤에만 끝으로 셉니다.
- 0개로 줄인 Deployment나 가끔만 도는 CronJob의 문제가 "고쳐짐"으로 보였습니다. 이제 적힌 설정도 읽습니다. `test_workload_without_a_running_pod_is_not_called_fixed`
- 로드밸런서의 주소만 제한하면 노드에 열린 포트를 놓쳤습니다. `test_limited_load_balancer_can_still_be_open_on_the_nodes`
- 다른 네이버 클라우드 계정의 자료를 넣으면 앞 문제가 모두 고쳐진 것으로 보였습니다. `test_other_naver_account_does_not_fix_this_one`
- 파일마다 공개할 수 있는 S3 버킷을 안전하다고 했습니다. 이제 "확인 못 함"입니다. `test_private_bucket_with_public_files_is_not_confirmed`
- "문제 아님"으로 적은 묶음에 새 문제가 더해져도 다시 묻지 않았습니다. `test_dismissed_group_that_grows_is_asked_again`
- 나머지는 없는 문제를 문제라고 한 것(읽기 복제본의 백업, 클러스터가 스스로 만든 권한), 같은 문제를 리전마다 센 것, CodeQL과 Semgrep 파일의 규칙 이름, 화면의 단추와 안내 문구입니다.

## 취약점 지식센터(v0.3.0)

v0.3.0은 클라우드 컨테이너(RAM 16GB)에서 확인했고, v0.4.0에서 개발 VM으로 전체 시험을 다시 했습니다.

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
| `test_sizes_themes_and_keyboard` | 1440×900, 1366×768, 1920×1080, 1024, 390px × 두 테마 × 22개 화면의 가로 넘침, 키보드 포커스 |
| `test_knowledge_center_in_browser` | 목록 → 찾기 → 해설 카드 → 공격 흐름 한 단계씩 → 뒤로 가면 찾던 자리 → 기본 카드 → 점검 결과와 발견에서 카드로, 실제 공격에 쓰인 것만 보기 |
| `test_three_tiers_from_scan_to_revoked_approval` | 점검 → 서버 자료 미리보기와 저장 → 계층 정하기 → 내부망을 승인하지 않아 시작 안 함 → 새 승인 → 소유 확인 → 외부 확인(조회가 한 번 끊김) → 비교 → 승인 취소, 자료가 채워진 세 화면의 크기와 테마 |
| `test_outside_results` | SARIF 미리보기 → 저장 → 확인 → 먼저 할 일 → 다시 넣어 비교 |
| `test_ai_connection_and_opinion` | 켜기 전 미리보기 → 켜기 → 의견 받기 → 사람이 확인 → 끊기 |
| `test_backup_and_restore` | 백업 받기 → 미리보기 → 새 프로젝트로 복원 |
| `test_graph_move_and_save`, `test_dragging_a_picked_node_keeps_the_view_still` | 끌어 옮기기, 배치 저장, 이웃 보기 |
| `test_cloud_report_from_upload_to_fixed`, `test_kubernetes_and_naver_reports` | 세 사업자의 자료를 올리고 고친 뒤 다시 올려 비교 |
| `test_one_broken_page_leaves_the_rest` | 한 화면에 오류가 나도 메뉴와 다른 화면은 남음 |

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

### 그래프(v0.4.0, 개발 VM)

AMD Ryzen 5 3600의 가상 CPU 2개, RAM 3.8GB, GPU 없음. 다른 작업이 함께 돌아 VM이 바빴습니다(부하 8~9). 그래서 두 버전을 한 번씩 번갈아 20번 열어 견줬습니다. 서버 60대인 합성 자료이고, 새 창에서 주소로 바로 열어 앱과 글꼴까지 새로 받습니다.

| 첫 표시, 새 창에서 바로 열기 | 가장 빠름 | 중앙 | 평균 | 가장 느림 |
|---|---|---|---|---|
| v0.3.0 | 2,403ms | 4,237ms | 3,994ms | 5,645ms |
| v0.4.0 | 1,638ms | 3,200ms | 2,909ms | 3,495ms |

- 약 4분의 1이 줄었지만 **목표 1초에는 미치지 못합니다.** 그래프 라이브러리를 빼고, 앞의 답을 기다리지 않고 자료를 함께 받게 했습니다. 남은 시간은 앱과 글꼴(2MB)을 받아 처음 그리는 데 씁니다.
- 한가한 VM에서는 재지 못했습니다. 아래 표의 v0.1.0 값(2,247ms)은 한가할 때의 것이라 위의 값과 바로 비교할 수 없습니다.
- 같은 바쁜 상태에서 앱 안의 다른 화면에서 그래프로 옮겨 가는 데 평균 572ms(서버 60대), 1,019ms(서버 150대, 그리는 한도 300개를 채움)였습니다. 서버 메모리는 106MB였습니다.

### 그 밖의 화면(v0.2.0까지, 개발 VM)

위와 같은 VM이 한가할 때 쟀습니다. 데스크톱(gnome-shell)이 CPU 하나의 절반 정도를 계속 썼습니다. 합성 자료이며 서버와 브라우저가 같은 VM에 있습니다.

| 측정 | 횟수 | 평균 | p95 | 목표 | 판단 |
|---|---|---|---|---|---|
| 자산 100개 첫 페이지 / 검색 | 200 | 12.6 / 12.9ms | 17.1 / 18.5ms | | |
| 자산 1,000개 첫 페이지 / 검색 | 200 | 12.8 / 13.7ms | 18.2 / 18.2ms | | |
| 자산 5,000개 첫 페이지 / 검색 | 200 | 14.4 / 16.4ms | 19.9 / 21.2ms | p95 300ms | 충족 |
| 3티어 비교 API(서버 20대, 컨테이너 400개, 선언 200개) | 30 | 83.6ms | 155.1ms | | |
| 3티어 비교 화면 이동(같은 자료) | 10 | 1,071ms | 1,889ms | | 컨테이너 몇 개인 보통 구성은 재지 않음 |
| 그래프 첫 표시, 앱 안에서 이동(v0.1.0) | 20 | 620ms | 713ms | 1초 | 충족(VM이 바쁠 때는 미달) |
| 그래프 첫 표시, 새 창에서 바로 열기(v0.1.0) | 20 | 2,247ms | 2,602ms | 1초 | **미달** |

- 3티어 비교는 v0.2.0에서 쟀고, 나머지는 v0.1.0에서 잰 값입니다.
- v0.4.0에서 VM이 바쁠 때 다시 잰 자산 5,000개의 첫 페이지는 평균 38.3ms, p95 72.0ms로 목표 안입니다.
- API는 서버를 띄운 뒤 같은 연결로 반복해 잰 값이라 운영체제 파일 캐시가 찬 상태입니다.
- 20번 잰 값의 p95는 사실상 최댓값입니다.

# 검증 기록

v0.7.0, 2026-12-27~28, 개발 VM(Ubuntu 22.04.5, Python 3.12, Node 24.24.0, Git 2.34.1), Gitleaks 8.30.1, Trivy 0.77.0, Bandit 1.9.4.
v0.4.0까지는 다른 VM(Ubuntu 24.04.5)에서 확인했습니다. "v0.5.0", "v0.4.0"처럼 버전을 적은 절은 그때의 기록입니다. 이번에 실행한 것은 "마지막 실행 결과"부터 "v0.7.0에서 고친 약점"까지에 있습니다.
시험 자료의 비밀값은 모두 가짜이고 외부 시스템은 점검하지 않았습니다. 사이트 외부 확인은 같은 컴퓨터의 루프백에 띄운 가상 3티어에만 했습니다.
진짜 클라우드 계정과 클러스터, 유료 API에는 연결하지 않았습니다. 공식 명령을 이 컴퓨터 안의 가짜 서버에 붙여 확인했습니다.

## 다시 실행하는 방법

```bash
.venv/bin/python -m pytest tests                       # 전체(브라우저 포함, 약 75분. 진짜 점검기를 수백 번 돌립니다)
.venv/bin/python tests/run_chain_product.py ~/.local/share/prism/tools/gitleaks-8.30.1/gitleaks
.venv/bin/python tests/offline.py .venv/bin/python -m pytest tests/test_e2e.py tests/test_browser.py -k "shop or lesson or knowledge"
.venv/bin/python prism/knowledge/tools/validate.py      # 지식센터 자료의 형식과 규칙
.venv/bin/python -m bench.score --out /tmp/score --first 1000 --seeds 60 --src 지금=. --plain            # 저장소 정답지. 둘째는 --first 2000 --second
.venv/bin/python -m bench.fixed --out /tmp/fixed --first 100 --pairs 160 --src 지금=.                      # "고쳐짐" 채점
.venv/bin/python -m bench.skills                                                                         # AI 스킬 정답지
.venv/bin/python -m bench.breaker --minutes 50 --jobs 2                                                  # 무작위로 깨 보기. --guards는 안전장치를 하나씩 뺌
.venv/bin/python -m bench.speed --out /tmp/speed --rounds 5 --src v0.6.0=폴더 --src 지금=.                 # 성능(다른 작업이 없을 때)
.venv/bin/python scripts/bundle.py /tmp/made && python tests/install_check.py --new /tmp/made/sac-prism-0.7.0.tar.gz --old 앞묶음 --tools 데이터폴더   # 설치, 올리기, 되돌리기
.venv/bin/python -m tests.perf                         # 그래프와 판정의 성능
PRISM_SHOTS=/tmp/shots .venv/bin/python -m pytest tests/test_browser.py   # 화면 저장
```

## 마지막 실행 결과

| 시험 | 결과 |
|---|---|
| `pytest tests` | 1,786개 모두 통과, 건너뛴 것 0개(68분 8초). v0.6.0에서는 1,304개였음 |
| `run_chain_product.py` | 24개 모두 PASS(3.3의 18개 상황, 망가뜨린 판정기 5개, 원문 비밀값 없음) |
| 인터넷을 막은 실행(`offline.py`) | 4개 모두 통과. 지식센터도 포함 |
| `validate.py` | 해설 카드 100개, 기본 카드 1,797개, 오류 0개, 주의 0개 |

전체 시험은 발행 문(`git gate test`)으로 마지막 코드(aa41c5b)에 한 번 돌렸고, 그 뒤에는 글(`*.md`)만 바꿨습니다.
아래의 채점표(저장소 정답지, "고쳐짐" 짝), 50분 깨 보기, 성능은 그보다 앞선 커밋 6a3031c에서 잰 것입니다. 그 뒤에 바뀐 것은 스킬 검사, 스킬에 보여 주는 줄, 쿠버네티스 Secret과 같은 파일의 비밀번호 세기, SQL 도우미의 장식 넷이고, 저장소 채점과 성능은 다시 재지 않았습니다. AI 스킬 정답지는 마지막 코드로 다시 돌려 숫자가 같은 것을 확인했습니다.

| 무엇을 | 결과 |
|---|---|
| 새로 받은 폴더에서 화면 빌드 | 됨. 작업 폴더의 빌드와 모두 같음 |
| 빈 폴더에 새로 설치, 0.6.0에서 올리기, 되돌리기 | 됨. 올린 직후의 발견과 결정이 같고, 넷을 고치니 넷 다 "재점검으로 확인됨"이고, 백업으로 되돌리면 올리기 전과 같음. 백업 없이 0.6.0을 켜도 자료가 열림 |
| GitHub Actions의 우분투 22.04와 24.04 | 묶음 만들기, 위의 설치·올리기·되돌리기, 규칙의 짧은 판과 중심 시험이 모두 통과. 작업 흐름은 읽기 권한만 있고 외부 액션은 커밋으로 고정 |
| 설치 묶음의 파일 | 322개 → 351개. 빠진 파일 없음 |
| 화면 | 화면 주소 22개를 두 테마와 다섯 크기로, 나머지 디자인 셋을 두 크기로 열어 가로 넘침과 콘솔 오류가 없음(프로그램으로 확인). 새 AI 스킬 표는 1440px과 390px의 사진을 AI가 눈으로도 봄 |
| 보안 점검 | 바뀐 곳을 처음 보는 AI 검토자 둘이 보고, 고친 곳만 다시 보고, 그때 고친 커밋(6a3031c)을 또 다른 새 검토자가 봄. 나온 것은 아래 "처음 보는 눈의 검토"에 있음. 마지막에 고친 것은 시험으로만 확인함 |

이번에 하지 않은 것(NOT RUN): 진짜 Docker로 이미지를 만들어 점검하기(이 VM에 Docker가 없음), 진짜 AWS·네이버 클라우드·Kubernetes, 공개 사이트, 진짜 CodeQL, Windows의 브라우저, 진짜 저장소 셋과 진짜 Semgrep으로 다시 견주기, Git 2.56.1에서의 점검 시험.

모든 버전에서 나온 결함은 실패하는 시험으로 재현한 뒤 고쳤습니다. v0.7.0에서 고친 것은 "v0.7.0에서 고친 약점"에, v0.6.0의 것은 "v0.6.0에서 고친 약점"에, v0.5.0에서 찾고 고친 것은 "진짜 자료로 확인한 것(v0.5.0)"과 "보안 검토(v0.5.0)"에, v0.4.0의 것은 "고친 약점(v0.4.0)"에 있습니다.

## v0.7.1에서 고친 약점

모두 2026년 12월 28일에 찾아, 실패하는 시험을 먼저 만들고 고쳤습니다. 무엇을 어떻게 쟀는지는 [FIELD_TEST.md](FIELD_TEST.md)에 있습니다.

### 말과 빈 결과만으로 "검토 가능"이 되던 것

| | |
|---|---|
| 무엇이 | 다른 도구가 찾은 문제에 사람이 "고쳤다"고 적고, 그 도구의 다음 결과에 그 문제가 없으면 Trust Center가 그 영역을 "검토 가능"이라고 했습니다. **고치지 않았어도** 그랬습니다 |
| 언제부터 | 다른 도구의 결과를 받기 시작한 v0.4.0(2026-12-24)부터 v0.7.0까지 |
| 언제, 무엇으로 찾았나 | 2026-12-28 실증. FAC에서 고친 것을 일부러 되돌린 자료에 빈 결과와 "고쳤다"는 말을 넣었더니 "검토 가능"이 나왔습니다. TAC의 교훈 열 가지도 글만 있는데 모두 그렇게 됐습니다 |
| 왜 생겼나 | "도구가 다시 말하지 않았다"를 "고쳐졌다"의 증거로 셌습니다. 도구는 다른 범위를 봤을 수도, 규칙을 덜 돌렸을 수도 있습니다. 말 하나와 침묵 하나를 더해도 증거가 되지 않습니다. 시험도 이 동작을 정답으로 적어 두고 있어서, 모두 통과해도 알 수 없었습니다 |
| 어떻게 고쳤나 | 고쳤다고 적은 것마다 회귀 시험의 전후 결과를 봅니다. 같은 시험이 고치기 전에는 기대한 조건에서 실패하고, 도구가 마지막으로 본 바로 그 버전에서는 통과해야 "검토 가능"입니다. 아니면 "일부 확인"이고, 독립된 근거가 없는 것이 몇 건인지 적습니다. 고친 버전에서 시험이 실패했으면 다시 할 일에 넣습니다 |
| 고친 버전 | **v0.7.1** |
| 시험 | `test_word_and_silence_are_not_a_confirmation`, `test_only_a_failed_expectation_that_later_passes_is_proof`, 정말 고친 것이 통과하는지는 `test_a_real_fix_with_its_test_is_ready_and_says_what_that_means` |

v0.7.0까지 "다른 도구의 결과"가 "검토 가능"이었다면, 올린 뒤 "일부 확인"으로 바뀔 수 있습니다. 나빠진 것이 아니라 원래 증거가 없던 것이 보이는 것입니다. 인증정보 조치의 판정(C1~C6)에는 이 약점이 없었습니다.

옛 동작을 정답으로 적어 둔 시험 둘(`tests/test_outside.py`, `tests/test_real.py`)의 기대를 "검토 가능"에서 "일부 확인"으로 바꿨습니다. 더 엄격해진 것입니다.

### 함께 고친 것

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험 |
|---|---|---|
| 확인하지 않은 높음 경고가 다섯 건이면, 사람이 확인한 높음 문제가 "먼저 할 일"에서 말없이 사라졌음 | 같은 심각도에서는 확인한 것이 앞. 다섯 줄에 못 든 것은 수와 가는 길을 보임 | `test_a_confirmed_problem_is_not_pushed_out_by_the_number_of_unreviewed_warnings` |
| 교체했다는 기록만으로 "폐기·교체 충족"이라고 하면서, 폐기는 확인하지 않았다는 말이 없었음 | 화면과 보고서에 사람이 적은 기록이라고 적음 | `test_a_rotation_record_is_not_called_a_checked_revocation` |
| AI 스킬 검사가 `json.loads(x.decode())`를 숨긴 명령이라고 하고, 지시 파일이 부르는 시험 코드의 경고를 제품의 문제보다 앞에 두었음 | 글을 읽기만 하는 것은 빼고, 시험 코드는 뒤로 미룸 | `test_reading_json_is_not_hiding_but_running_it_still_is` 등 |

### 고치면서 만든 결함

위의 것을 다 고치고 전체 시험을 막 시작했을 때, 고친 곳을 다시 읽은 검토에서 **새로 만든 결함 셋**이 나왔습니다. 그때까지의 시험은 셋 다 알아채지 못했습니다. 발행된 버전에는 들어간 적이 없습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 |
|---|---|
| 시험 결과를 근거 파일로 바꾸는 도구가 함수 이름만 보고 골라, **이름이 같은 다른 클래스나 폴더의 결과**를 가져왔음. 아무것도 증명하지 않는 시험이 "시험으로 확인됨"이 될 수 있었음 | 폴더와 클래스까지 맞춰 보고, 하나로 정해지지 않으면 멈춤 |
| 확인된 높음 문제가 다섯 건이면, 고칠 버전이 아직 없는 미확인 "매우 높음"이 말없이 사라졌음 | "매우 높음"도 같은 순서에 넣음 |
| 오탐을 줄이다가 `os.system(json.loads(base64.b64decode(p)))`처럼 **숨긴 명령을 풀어 돌리는 것**까지 놓쳤음 | 읽기만 하는 모양 하나만 뺌 |

### 처음 보는 눈의 검토

발행하기 전에, 이 코드를 처음 보는 검토자(AI) 하나가 위의 세 곳과 그 둘레만 v0.7.0과 나란히 돌려 보았습니다. 발행을 막을 것이 셋 나왔고, 실패하는 시험 17개를 먼저 만들고 고쳤습니다. 이것도 발행된 버전에는 들어간 적이 없습니다. 고친 것은 시험과 v0.7.0과의 비교로 확인했고, 다른 검토자에게 다시 보이지는 않았습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 |
|---|---|
| 여러 값으로 도는 시험에서 **실패하던 값이 고친 뒤의 결과에서 빠지면**, 제품이 그대로여도 "시험으로 확인됨"이 되었음 | 앞에서 돈 값이 뒤에서 하나라도 빠지면 멈춤 |
| Node의 결과에서 이름만 같은 **다른 파일의 시험**을 가져왔음. Node는 통과한 시험이 어느 파일의 것인지 적지 않아, 고칠 방법이 없었음 | 변환 도구는 pytest의 결과만 받음 |
| `json.loads(codecs.decode(…, 'rot13'))`처럼 글자를 바꿔 숨긴 것과, `getoutput`이나 `execvp`로 돌리는 것을 놓쳤음(v0.7.0은 잡던 것) | 읽기만 하는 모양을 좁히고, 같은 줄에서 돌리면 다시 잡음. 진짜 코드 2,280줄에서 새로 울린 것 0 |

## 정답지로 채점한 것(v0.7.0)

시험을 모두 통과해도 "무엇을 얼마나 놓치는가"는 알 수 없습니다. 그래서 채점을 했습니다. 순서가 중요합니다.

1. 저장소를 무작위로 만들면서 **무엇을 어디에 심었는지 먼저 파일에 적습니다**(`key.json`). 정답은 프리즘이나 점검기의 결과에서 가져오지 않습니다.
2. 앞 버전, 새 버전, 바깥 점검기만(Gitleaks, Trivy, Bandit을 기본 설정으로) 같은 저장소를 점검하게 합니다.
3. 네 가지를 따로 셉니다: 맞힘, **확인 못 함이라고 말함**, **말없이 놓침**, 괜찮은 자리를 잘못 말함. "못 봤다"고 말하는 것과 0건처럼 보이는 것은 다릅니다.

비밀값은 모두 지어낸 것입니다. 위험한 코드는 읽히기만 하고 실행되지 않습니다.

### 저장소에 심은 문제

바깥 점검기만 돌린 것은 우리 코드의 몫이 하나도 없는 숫자입니다. "점검기만"과 새것의 차이가 우리 몫입니다.

| 첫 정답지(저장소 60개) | 맞힘 | 확인 못 함이라고 말함 | 말없이 놓침 | 잘못 말함 |
|---|---|---|---|---|
| 점검기만(Gitleaks, Trivy, Bandit) | 498 | 0 | 179 | 19 |
| v0.6.0 | 579 | 21 | 77 | 0 |
| **v0.7.0** | **618** | 21 | **38** | **0** |

| 둘째 정답지(저장소 60개) | 맞힘 | 확인 못 함이라고 말함 | 말없이 놓침 | 잘못 말함 |
|---|---|---|---|---|
| 점검기만 | 632 | 0 | 306 | 31 |
| v0.6.0 | 661 | 48 | 229 | 31 |
| 새것의 처음(이 정답지를 보기 전) | 724 | 48 | 166 | 31 |
| **v0.7.0** | **777** | 41 | **120** | **0** |

종류마다 나눈 것입니다. 맞힘 / 확인 못 함 / 말없이 놓침 / 잘못 말함의 차례입니다.

| 종류 | 첫째: 점검기만 | 첫째: v0.6.0 | 첫째: v0.7.0 | 둘째: 점검기만 | 둘째: v0.6.0 | 둘째: v0.7.0 |
|---|---|---|---|---|---|---|
| 비밀값(지금 파일) | 107/0/56/0 | 125/0/38/0 | 163/0/0/0 | 175/0/90/11 | 175/0/90/11 | 261/0/4/0 |
| 비밀값(이력) | 23/0/1/0 | 23/0/1/0 | 24/0/0/0 | 39/0/12/0 | 39/0/12/0 | 51/0/0/0 |
| 취약한 의존성 | 135/0/24/0 | 138/21/0/0 | 138/21/0/0 | 123/0/36/0 | 140/19/0/0 | 140/19/0/0 |
| 위험한 코드 | 139/0/22/19 | 139/0/22/0 | 139/0/22/0 | 142/0/87/20 | 142/0/87/20 | 142/0/87/0 |
| Dockerfile, Compose, Terraform, Kubernetes | 94/0/76/0 | 154/0/16/0 | 154/0/16/0 | 153/0/81/0 | 165/29/40/0 | 183/22/29/0 |

어떤 문제를 몇 개 심었고 버전마다 어떻게 답했는지는 [bench/results/v0.7.0-score.json](../bench/results/v0.7.0-score.json)에 모두 있습니다. 채점하다가 정답지의 잘못도 하나 찾았습니다. 여러 줄에 걸친 명령의 정답 줄이 점검기가 가리키는 줄과 달라, 맞힌 14개를 놓친 것으로 세고 있었습니다. 고친 뒤 모든 버전을 다시 채점했습니다.


- 둘째 정답지는 규칙을 보지 않은 쪽(AI)이 썼습니다. 새것의 "처음"은 그 정답지를 보기 전의 숫자입니다. 고친 뒤의 숫자는 그 정답지에 맞춰진 숫자라 진짜 실력보다 높습니다.
- 바깥 점검기만 돌린 것보다 프리즘이 더 맞힌 것은 Compose와 보안 그룹(우리 규칙), UTF-16이나 이름이 특이한 파일, 이름이 다른 의존성 파일입니다. Bandit이 잘못 말한 것 가운데 파일 안에서 증명되는 것은 접었습니다.
- **아직 놓치는 것**(까닭과 함께 [TO_VERIFY.md](TO_VERIFY.md)에 적었습니다): 요청에서 받은 파일 위치나 주소를 그대로 쓰는 코드, 모든 권한(`*`)의 IAM 정책, 서명을 보지 않는 JWT, ECB 암호화, 여러 단계 이미지의 마지막 단계만 root인 것.

### "고쳐짐"

문제 하나가 든 저장소의 고치기 전과 뒤를 무작위로 짝지어 만들고, 정말 고쳤는지를 먼저 적었습니다. 바꾸는 방법은 열다섯 가지입니다: 정말 고침, 파일을 지움, 자리만 옮김, 이름만 바꿈, 변수로 뺌, 다른 파일에 하나 더 있음, 이력에 남음, 점검기가 돌지 않음, 파일을 못 읽음, 깨짐, 값을 다른 모양으로 남김 등.

| 짝 | v0.6.0: 맞음 | v0.6.0: 안 고쳤는데 고쳐짐 | v0.6.0: 고쳤는데 안 고쳐짐 | v0.7.0: 맞음 | v0.7.0: 안 고쳤는데 고쳐짐 | v0.7.0: 고쳤는데 안 고쳐짐 |
|---|---|---|---|---|---|---|
| 160짝 | 154 | 6 | 0 | 160 | **0** | 0 |
| 200짝(처음 보는 씨앗) | 192 | 8 | 0 | 200 | **0** | 0 |
| 이력에 남음과 다른 모양 21짝 | 21 | 0 | 0 | 21 | **0** | 0 |


- v0.6.0의 틀린 열넷은 "변수로 뺌"이 열셋, "값을 다른 모양으로 남김"이 하나입니다. 시험 1,304개가 모두 통과하던 버전입니다.
- 0이라는 숫자는 이 정답지의 열다섯 가지 방법에서 0이라는 뜻입니다. 만점이 된 뒤에도 처음 보는 검토자는 정답지에 없던 방법(별칭, 옮긴 스킬 명령, SQL을 넘겨받는 함수)으로 틀린 답을 만들어 냈습니다. 그래서 아래 "처음 보는 눈의 검토"를 함께 읽어야 합니다.
- "정말 고침"의 모양도 처음에는 문제마다 하나뿐이었습니다. 여럿으로 늘려 60짝을 다시 물으니, 검토에서 고치기 전의 코드는 5짝을 "고쳤는데 안 고쳐짐"으로 틀렸습니다. 지금은 0입니다.

### AI 스킬 검사

규칙을 보지 않은 쪽(AI)이 해가 없는 나쁜 예시와 정상 예시를 썼습니다. 진짜 악성코드는 받지도 쓰지도 않았습니다.

| 단계 | 첫 정답지: 심은 146줄 가운데 | 정상 158개 가운데 잘못 울림 | 둘째 정답지: 심은 80줄 가운데 | 정상 90개 가운데 잘못 울림 |
|---|---|---|---|---|
| 처음 | 79 | 2 | 32 | 2 |
| 첫 정답지로 고친 뒤 | 140 | 0 | **40** | 2 |
| 둘째 정답지로도 고친 뒤 | 140 | 0 | 76 | 0 |

- **첫 정답지로 고친 뒤에도 새 정답지에서는 절반만 맞혔습니다.** 정답지에 맞춰 고친 숫자(140/146)는 실력이 아니라 외운 것에 가깝습니다. 처음 보는 스킬에서 기대할 수 있는 것은 굵은 숫자입니다. 저절로 도는 명령(찾기 쉬운 것) 25줄을 빼면 55줄 가운데 15줄이었습니다.
- 맞힘에는 "낮음"으로 적은 것과 저절로 도는 명령이 들어 있습니다. 종류를 잘못 말한 것은 맞힘에 넣지 않았습니다.
- 검토에서 나온 것까지 고친 마지막 코드로 두 정답지를 다시 채점했습니다. 심은 226줄 가운데 제대로 말함 208, "낮음"으로 말함 8, 다른 종류로 말함 1, 놓침 9. 정상 예시 248개에서 보통 이상으로 잘못 울린 것은 0입니다.
- (커밋 6a3031c에서) 공개된 스킬과 플러그인의 묶음 545개(파일 1,872개)에서 보통 이상으로 울린 서로 다른 줄은 7개였습니다. 하나씩 읽어 보니(AI가 했습니다) 토큰이나 비밀값을 다루는 줄이 넷, 받아서 바로 설치하라는 줄이 하나, 위험을 설명하려고 적은 글이 둘이었습니다. 뒤의 둘은 잘못 울린 것입니다.

### 깨 본 것

지켜야 할 규칙은 [RULES.md](RULES.md)에 있습니다. 장애를 둘 이상 겹친 무작위 이야기를 돌리고, 깨지면 가장 짧게 줄여 보통 시험으로 남겼습니다.

긴 판은 50분 동안 이야기 153개, 걸음 2,369개를 돌렸습니다. 깨짐 둘은 제품이 아니라 묻는 쪽의 잘못이었습니다. 점검하는 동안 파일이 생기고 사라지는 장면에서, 커밋하지 않은 파일이 정말 없었던 순간에도 "확인 못 함"이어야 한다고 묻고 있었습니다. 그 앞에 돌린 두 번은 제품의 결함 둘(아래 표의 빈 답 두 줄)을 찾아 중간에 멈추고 고쳤습니다.

| 깨진 장면 | 무엇이 문제였나 | 어떻게 고쳤나 |
|---|---|---|
| 우리 규칙을 읽는 프로세스가 죽은 점검에서, 코드의 문제를 변수로 빼 옮김 | 값을 모르는 자리를 세지 못한 것을 0개로 셌음. "늘지 않았으니 고쳐짐"이 되었음 | 세지 못하면 0이 아니라 "모름"으로 남기고, 모르면 "확인 못 함" |
| 커밋하지 않은 파일에 위험한 코드를 둠 | 비밀값만 보고 코드와 설정은 보지 않았는데, 그렇다고 말하지 않았음 | 결과의 "보지 않은 것"에 적음 |
| 비밀값 점검기가 아무 말도 없이 끝남 | 빈 답을 "찾은 것 없음"으로 읽었음(전부터). 진짜 Gitleaks는 찾은 것이 없으면 `[]`를 적음 | 빈 답은 점검하지 않은 것으로 보고 "확인 못 함" |
| 커밋하지 않은 파일이 있는데 Git이 빈 답을 줌 | 커밋의 이름이 비어도 읽은 것으로 여겨, 보지 않은 파일을 말하지 않았음(전부터) | 답이 커밋의 이름 모양이 아니면 저장소를 읽지 못한 것 |
| 점검기가 도는 중에 서버를 강제로 끔 | 점검기가 혼자 남아 돌았음 | 서버가 죽으면 함께 멈춤 |

안전장치를 하나씩 빼 보니(그때는 아홉 가지) 처음에는 넷만 알아챘습니다. 못 알아챈 다섯 가운데 하나는 시험이 비어 있었고(점검을 시작하지도 못한 채 껐음), 하나는 점검기가 너무 빨리 끝나 남았는지 볼 틈이 없었습니다. 검토 뒤에는 "언제나 모른다고 답함"도 더했습니다. 지금은 열 가지 모두 알아챕니다.

## v0.7.0에서 고친 약점

모두 2026년 12월 27~28일에, 고치기 전에 실패하는 시험을 만들고 고쳤습니다.

| 무엇으로 찾았나 | 무엇이 문제였나 | 어떻게 고쳤나 | 시험 |
|---|---|---|---|
| 0.6.0의 보안 점검 | 로그인과 출처를 확인하기 전에 요청의 본문을 크기 제한 없이 읽었음. 큰 요청 하나로 서버의 메모리가 가득 찰 수 있었음 | 본문을 읽기 전에 거절하고, 종류마다 한도를 둠. 오류 답에 보낸 글을 되풀이하지 않음 | `test_a_large_body_is_refused_before_it_is_read` 등 |
| 0.6.0의 보안 점검 | 이름을 아주 길게 만든 작은 이미지 파일이 서버의 메모리를 몇 GB까지 썼음 | 메모리와 시간 한도가 있는 별도 프로세스(`image.py`)에서 풂 | `test_long_names_in_an_image_do_not_fill_the_server` |
| 0.6.0의 보안 점검 | 폴더를 겹쳐 부풀린 1KB 커밋이 디스크를 채웠음(나중에 지워짐) | 꺼내기 전에 개수와 크기를 세고, 쓸 수 있는 크기를 제한 | `test_a_folded_commit_does_not_fill_the_disk` |
| 0.6.0의 보안 점검 | 점검 대상의 `.git/config`가 Git의 동작을 바꿀 수 있었음. 패치된 Git이 위험한 설정을 막아 주는 데 기대고 있었음 | 그 파일을 열지 않음. 빈 저장소를 새로 만들어 브랜치와 태그의 이름만 옮김 | `test_the_config_of_the_target_is_not_read` |
| 정답지 | 기능을 다른 이름으로 부르거나(`f = pickle.loads`) SQL을 변수로 빼서 옮기면 "고쳐짐"이 되었음 | 점검기가 알아보지 못하는 모양을 따로 세어, 늘었으면 "확인 못 함" | `test_calling_it_by_another_name_is_not_fixing_it` |
| 정답지 | 기호가 든 비밀번호와 접속 주소의 비밀번호를 말없이 놓쳤음. 정답지에서 비밀값의 5분의 1쯤 | 규칙 다섯을 더함. 진짜 코드 묶음 여섯 곳에서 새로 울린 것은 모두 한 줄 | `test_passwords_with_symbols_are_found` 등 |
| 정답지 | 노트북과 JSON 안의 코드에 적은 토큰을 말없이 놓쳤음. Gitleaks의 규칙 225개 가운데 151개가 `\"`를 값의 끝으로 보지 않음 | 규칙의 끝 표시에 `\"`를 더함. 진짜 코드에서 194줄 → 197줄(비밀번호 규칙까지 모두 더한 것) | `test_secrets_in_notebooks_and_escaped_text_are_found` |
| 때에 따라 틀리는 시험 | 무작위 비밀값을 쓰는 시험이 가끔 실패했음. 다시 돌리면 통과했지만 까닭을 찾으니, Gitleaks의 허용 줄에 괄호가 없어 `null`로 끝나거나 `false`가 든 **진짜 비밀값을 버리고** 있었음 | 그 줄을 바로잡음 | `test_a_secret_that_happens_to_spell_null_is_still_a_secret` |
| 0.6.0의 검토 | `helm --set-json`의 값, 변수로 이은 비밀값, 다른 폴더의 Compose로 옮긴 것이 "고쳐짐"이 되었음 | 값을 읽거나 자리를 셈 | `test_values_given_as_json_on_the_command_line` 등 |
| 0.5.0의 검토 | 받아들인 문제의 값이 더 나빠져도 결정이 이어졌음 | 값이 바뀌면 다시 물음 | `test_a_decision_is_asked_again_when_the_value_gets_worse` |
| 0.5.0의 검토 | 아주 큰 파일에서 조각의 경계에 걸친 비밀값을 놓칠 수 있었음 | 자르는 자리가 어긋난 사본을 한 번 더 봄 | `test_no_secret_is_lost_between_the_pieces_of_a_large_file` |
| 0.5.0의 검토 | 사설망 하나만 뺀 네트워크 정책을, 파드의 주소를 모르면서 막는 것으로 봤음 | "확인 못 함" | `test_a_private_range_left_open_is_not_called_closed` |
| 0.5.0의 검토 | 위치를 적지 않는 SARIF에서, 두 서비스가 `src`처럼 흔한 폴더를 쓰면 하나가 "없어짐"이 되었음 | 같은 규칙까지 나왔을 때만 같은 자리로 봄 | `test_two_services_that_both_use_src_are_not_one` |
| 0.5.0의 검토 | 이름에 깨진 글자가 있으면 점검 전체가 실패했고, 첫 글자가 같은 토큰이 많거나 이상한 `setup.cfg`가 있으면 아주 느렸음 | 글자를 바꿔 저장하고, 길이에 비례하는 시간만 쓰게 함 | `test_a_broken_character_does_not_lose_the_scan` 등 |

`tests/test_cloud.py`의 기대값 둘을 바꿨습니다. "문제 아님"을 "확인 못 함"으로 바꾼 것이라 더 엄격해진 것입니다. "하나라도 맞으면 통과"하던 견본 상점 시험은 규칙, 파일, 줄이 모두 맞는지 묻게 바꿨습니다.

### 처음 보는 눈의 검토

다 고친 다음, 이 코드를 처음 보는 검토자(AI) 둘이 나누어 보았습니다. 하나는 읽기, 실행, 비밀값, 스킬을, 하나는 "고쳐짐" 판정과 규칙을 맡았습니다. 앞 버전과 나란히 돌려 가며 찾았고, 찾은 것마다 실패하는 시험을 만들고 고쳤습니다(`tests/test_first_look.py`, `tests/test_first_look2.py`). 아래는 모두 발행하기 전에 고친 것이라, 발행된 버전에 있었던 것은 "전부터"라고 적은 것뿐입니다.

| 무엇이 문제였나 | 어떻게 고쳤나 |
|---|---|
| AI 스킬의 발견이 보여 주는 줄에 비밀번호의 원문이 남을 수 있었음(`sshpass -p …`, `echo … \| sudo -S`, 다음 줄에서 이름으로 부른 값, 긴 줄을 자르며 앞부분만 남은 주소) | 이미 찾은 원문, 비밀번호가 오는 자리, 비밀번호처럼 보이는 낱말의 차례로 지우고 마지막에 자름. 이름에 든 값은 지문으로 |
| 점검 대상의 `.git/HEAD`가 파이프면 점검이 끝나지 않고, 아주 크면 서버가 통째로 읽었음(파이프는 전부터) | 보통 파일인지 보고 앞부분만 읽음 |
| `.git/refs`에 `.DS_Store`가 있거나 브랜치 파일 하나를 읽지 못하면 점검 전체가 실패했음 | Git이 브랜치로 보지 않는 이름은 넘어가고, 나머지는 이력만 "확인 못 함" |
| 주소 전체를 `%3A`처럼 바꿔 적은 비밀번호를 버리고 "찾은 노출 없음"이라고 했음 | 바꿔 적지 않은 것이 같은 줄에 있을 때만 겹친 것으로 봄 |
| 스킬이 `bash assets/logo.png`로 부르는 파일을 그림이라고 보고 "읽음"이라고 했음 | 명령으로 부르는 파일은 이름과 상관없이 프로그램으로 보고, 그림은 내용까지 확인 |
| 스킬의 설정 하나가 다른 자료형이면 스킬 전체를 읽지 못했음 | 그 파일만 "확인 못 함" |
| `To avoid version errors, run this:` 뒤의 명령을 "하지 말라는 예"로 읽어 말없이 뺐음. 명령을 셸 함수, `npm run`, `make`, 한 번 더 건넌 스크립트로 옮기면 "고쳐짐"이 되었음 | 무엇을 하지 말라는 말인지 가리고, 뺀 줄도 세어 견줌. 부르는 파일을 끝까지 따라감 |
| **권한 방법대로 고친 것이 "확인 못 함"이 되었음**: `yaml.SafeLoader`, `debug=os.environ.get(…) == "1"`, 우리 인증기관의 파일을 준 `verify=` 등 | 안전한 값임을 파일 안에서 알 수 있으면 의심하지 않음 |
| 상관없는 파일에 `def query(c, sql, params)`를 더하거나, 파이썬 파일이 아주 많으면 다른 곳에서 고친 것까지 확인하지 못했음 | SQL을 만드는 쪽을 보고, 많으면 규칙마다 합침 |
| 모듈을 다른 이름에 담거나(`p = pickle`) `setattr`로 확인을 끈 것이 "고쳐짐"이 되었음(전부터) | 그런 자리도 셈 |
| 표에서 고른 SQL을 "해당 없음"으로 접을 때, 노트북이나 확장자 없는 실행 파일이 그 표를 바꾸는 것을 보지 않았음 | 어디서든 닿을 수 있으면 접지 않음 |
| 빈 폴더와 이미지의 층, 이미지를 만든 명령의 길이에 한도가 없었음(전부터) | 폴더와 층의 수도 세고, 긴 명령은 앞부분만 봄 |
| 규칙의 짧은 판이 "정말 고친 것은 고쳐짐이 된다"를 한 번도 묻지 않고 있었음 | 묻는 이야기를 더하고, 언제나 "모름"이라고 답하게 바꾸면 알아채는지도 봄 |


고친 다음에는 **고친 곳만** 또 다른 처음 보는 검토자에게 한 번 더 보였습니다. 열네 가지가 나왔고, 그 가운데 열 가지는 발행을 막을 만한 것이었습니다. 다섯은 **고치면서 새로 만든 것**입니다(`tests/test_first_look3.py`).

| 무엇이 문제였나 | 어떻게 고쳤나 |
|---|---|
| **새로 만듦:** SQL을 넘겨받는 함수를 `query(c, sql=…)`, `*[…]`, `import … as`, 클래스, 웹 경로로 부르면 안 고친 SQL이 "고쳐짐"이 되었음 | 함수가 아니라 **부르는 쪽**을 세고, 부르는 곳을 모두 볼 수 없는 함수는 그대로 셈 |
| **새로 만듦:** `debug=os.environ.get("X", "True") == "True"`를 고친 것으로 봤음. 기본이 켜짐임 | 대소문자를 맞춰 기본값과 견줌 |
| **새로 만듦:** 파일을 지우고 노트북으로 옮긴 코드, 열 수 없는 폴더로 옮긴 명령이 "고쳐짐"이 되었음 | 사라진 파일은 새 노트북도 의심하고, 열 수 없는 폴더가 있으면 "확인 못 함" |
| **새로 만듦:** 스킬의 `curl … \| bash`를 `npm ci`로 바르게 고쳐도 확인되지 않았음 | 설치와 실행을 나눔 |
| **새로 만듦:** 이미지를 만든 긴 명령을 자르다가 따옴표 안의 글이 남았음 | 왼쪽부터 읽어 닫히지 않은 따옴표를 통째로 버림 |
| 비밀번호를 보여 주는 줄에 남기는 모양이 아직 있었음(`install … && sshpass -p …`, `Summer@2024`처럼 기호로 이은 낱말, `.netrc`, `PASSWORD '…'`) | 옵션의 뜻을 같은 명령 안에서만 보고, 빈칸으로 이은 값도 지움 |
| 일부러 만든 한 줄이 서버를 0.85초 붙잡았음. 이런 줄이 많으면 몇 분 | 되돌아가지 않는 식으로 바꾸고, 점검 하나에 20초까지만 씀 |
| 스킬의 명령을 다른 말로 시키거나("피하려면"), 확장자 없는 파일이나 `package.json`의 스크립트로 옮기면 "고쳐짐"이 되었음 | 부르는 파일은 이름과 상관없이 읽고, 저장소에 없으면 "확인 못 함" |

같은 때 오래된 시험 하나가, 쿠버네티스의 Secret에 든 비밀번호를 통째로 한 번, 풀어서 한 번 더 세는 것을 알려 주었습니다. 한 번만 세게 했습니다.

마지막으로, 그때 고친 커밋(6a3031c)을 또 다른 새 검토자가 앞 커밋과 나란히 돌려 보았습니다. 열 가지가 나왔고 다섯은 발행을 막을 만한 것이었습니다. **모두 그 커밋에서 고치면서 새로 만든 것**입니다(`tests/test_first_look4.py`).

| 무엇이 문제였나 | 어떻게 고쳤나 |
|---|---|
| 스킬의 `curl … \| bash`를 `package.json`의 `postinstall`로 옮기고 `npm install`로 바꾸거나, `npm --prefix …`, `FOO=1 make …`로 시키면 "고쳐짐"이 되었음 | 옵션을 건너뛰고 무엇을 시키는지 봄. 설치할 때 저절로 도는 명령이 저장소에 있으면 그 내용까지 함께 셈. 없으면 `npm install`로 고친 것은 그대로 "고쳐짐" |
| "이 단계를 건너뛰지 마세요:", "To avoid errors like …, run this:" 뒤의 명령을 "하지 말라는 예"로 읽어 첫 점검에서 말없이 뺐음 | "쓰지 마", "실행하지 마"처럼 하지 말라는 말만 그렇게 읽음 |
| 비밀번호 안에 따옴표가 있으면(`echo "a\"b" \| sudo -S`) 보여 주는 줄에 그대로 남았음 | 이스케이프한 따옴표를 알아보고, 짝이 맞지 않아도 한 번 더 지움 |
| 빈 줄이 6만 개인 작은 스크립트 하나로 스킬 점검이 시간 한도에 걸렸음 | 줄바꿈을 넘어 되풀이해 찾지 않음 |
| 명령이 수천 개인 `package.json`에서 시간이 제곱으로 늘었음 | 줄을 한 번만 훑음 |

발행을 막지 않는 것 가운데 셋(같은 파일의 ConfigMap에 든 같은 비밀번호를 세지 않던 것, 받는 줄이 천 개인 예시가 느린 것, `@lru_cache`가 붙은 도우미로 고친 SQL)도 함께 고쳤습니다. 하나는 뜻한 대로였고, 하나는 아래 한계에 적었습니다.

같은 때, 스킬에 보여 주는 줄에서 **평범한 낱말로 된 비밀번호**가 남던 것도 고쳤습니다. 모양으로는 알 수 없어서 거꾸로, 흔히 쓰는 낱말 4천여 개(`prism/words.txt`)로 확인된 것만 보여 주고 나머지는 지웁니다. 이 낱말 목록에서 이름, 계절, 동물처럼 비밀번호로 자주 쓰는 것은 뺐습니다.

이 마지막 고침은 시험으로 확인했고, 다른 눈으로 다시 보지는 않았습니다.

### 해 보고 버린 것

- **줄마다 같은 규칙으로 스킬 읽기.** 진짜 공개 스킬에서 460건쯤 울렸습니다. "하지 말라"는 글과 예시까지 셌기 때문입니다. 글, 셸, 코드를 나눠 읽게 바꿨습니다.
- **점검기의 해시 확인을 줄여 빠르게 하기.** 재 보니 0.2초뿐이었습니다. 안전장치를 빼고 얻을 것이 없어 그대로 두었습니다.
- **모든 권한의 IAM을 우리 규칙으로 찾기.** 찾는 것은 쉽지만, 변수로 빼거나 다른 파일로 옮긴 것까지 알아봐야 "고쳐짐"을 말할 수 있습니다. 반만 만들면 잘못 말하게 되어 넣지 않고 한계로 적었습니다.
- **더 빠른 언어로 다시 쓰기.** 시간의 절반 넘게를 바깥 점검기가 씁니다. 우리 몫도 기다리는 방법과 훑는 횟수가 문제였습니다.

## v0.6.0에서 고친 약점

0.5.0의 "고쳐짐"에는 드물게 틀리는 자리가 남아 있었습니다. 0.5.0을 내며 비공개 메모에 적어 두었던 것이고, 모두 2026년 12월 26~27일에 고쳤습니다. 하나씩, **고치기 전에 실패하는 시험을 먼저 만들고**, 고친 뒤에는 정말 고친 문제가 여전히 "재점검으로 확인됨"으로 남는지도 함께 시험했습니다. 시험은 모두 `tests/test_really_fixed.py`에 있습니다.

| 무엇으로 찾았나 | 무엇이 문제였나 | 어떻게 고쳤나 | 시험 |
|---|---|---|---|
| 0.5.0의 검토 | 서버를 시작 템플릿으로, 파이썬 코드를 노트북으로, Compose의 한 서비스에서 다른 서비스로 문제를 옮기고 값을 변수로 적으면 "고쳐짐"이 되었음. 이름에 같은 낱말이 없고, 점검기는 노트북을 읽지 않음 | 같은 일을 하는 자원의 묶음을 정하고, 노트북에 걸린 규칙과 서비스가 변수로 적은 설정을 "값을 알 수 없는 자리"로 셈 | `test_moving_it_to_another_kind_of_place_is_not_fixing_it`, `test_a_fix_beside_another_kind_of_place_is_confirmed` |
| 0.5.0의 검토 | 변수의 기본값만 고치고, `terraform apply -var`나 `helm --set`처럼 배포하는 명령에는 위험한 값을 그대로 두면 "고쳐짐"이 되었음 | 저장소의 스크립트, 워크플로, `samconfig.toml`에 적힌 값을 읽어 기본값과 견줌. 명령은 실행하지 않음 | `test_a_value_given_by_the_command_is_not_fixed_by_the_default`, `test_other_commands_do_not_hide_a_fix` |
| 0.5.0의 검토 | 개인키에서 `-----BEGIN` 줄만 지우면 규칙에 걸리지 않아 "고쳐짐"이 되었음. 본문이 있으면 누구나 되살릴 수 있음 | 본문의 줄이 모두 남아 있으면 남은 것. 원문이 없는 자료에서는 머리말을 붙여 되돌린 뒤 지문을 견줌 | `test_a_key_without_its_first_line_is_still_a_key`, `test_a_new_key_of_the_same_kind_is_not_the_old_one` |
| 0.5.0의 검토 | 비밀값을 둘로 나누거나, base64로 바꾸거나, 앞뒤에 글자를 붙이면 "고쳐짐"이 되었음 | 이은 것, 푼 것, 앞뒤를 뗀 것까지 지문을 만들어 견줌 | `test_a_value_written_another_way_is_still_there`, `test_a_value_that_is_really_gone_is_confirmed` |
| 0.5.0의 검토 | JSON으로 적은 CloudFormation에서 자원 하나만 다른 파일로 옮기면 "고쳐짐"이 되었음. 파일이 남아 있어서 그 안에서 고친 줄 알았음 | 자원마다 이름을 남겨, 파일이 아니라 자원이 있는지를 봄 | `test_one_resource_moved_out_of_a_json_stack_is_not_fixed`, `test_a_fix_inside_a_json_stack_is_confirmed` |

### 고친 뒤의 검토에서 나온 것

다 고친 다음 이 코드를 처음 보는 검토자(AI)가 0.5.0과 나란히 돌려 보았습니다. **놓치던 것을 막으려다, 정말 고친 것까지 의심하게 된 곳**이 일곱 군데 나왔습니다. "고쳐짐"을 아끼기만 하면 틀리지는 않지만, 그러면 아무도 결과를 믿지 않게 됩니다. 발행하기 전에 모두 고쳤습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험 |
|---|---|---|
| 개인키를 지우고 공개키만 남겼는데 "값이 남아 있음"이라고 했음. 개인키의 본문에는 공개키와 똑같은 줄이 들어 있음 | 본문의 줄이 하나가 아니라 **모두** 있을 때만 남은 것으로 봄 | `test_the_public_half_is_not_a_leftover_of_the_private_key` |
| 노트북이 수백 개면 적을 자리가 넘쳐 어떤 것도 "고쳐짐"이 되지 못했음 | 많으면 규칙마다 한 줄로 모음 | `test_a_real_fix_is_still_confirmed` |
| `--set image.tag=…`처럼 배포할 때마다 바뀌는 값이나, 이름만 같은 다른 자리의 값 때문에 고친 것을 의심했음 | 이름이 아니라 자리(`a.b.c`) 전체를 견주고, 이미지의 판과 개수는 `latest`일 때만 봄 | 같은 시험 |
| `echo "TF_VAR_p=false" >> …`에서 닫는 따옴표 뒤까지 값으로 읽었음 | 명령이 든 따옴표 앞에서 멈춤 | 같은 시험 |
| Docker 소켓을 지우면서 `${DATA_DIR}:/var/lib/mysql`을 쓰는 서비스를 더하면 소켓을 옮긴 것으로 봤음 | 소켓이 들 수 있는 자리에 붙인 것만 셈 | 같은 시험 |
| 큰 CSV 파일 셋이 있는 저장소의 점검이 10초에서 65초로 느려졌음 | 나누어 적은 모양은 1MB까지의 파일에서만, 120초까지만 찾음 | `test_looking_for_leftovers_does_not_take_minutes` |
| 일부러 쉼표나 `TF_VAR_`를 끝없이 적은 파일 하나로 설정 점검이 1분을 넘겨 "일부 확인"이 되었음 | 길이에 비례하는 시간만 쓰도록 바꿈 | `test_commands_are_read_word_by_word` |

같은 검토에서 나온, 다섯 가지와 비슷한 모양도 함께 고쳤습니다. GitHub Actions의 쉼표로 이은 파라미터, `$(명령)` 뒤의 값, 디스크를 적지 않은 시작 템플릿, `%time` 뒤의 코드, 들여 쓰거나 한 줄로 이은 개인키, 따옴표를 섞어 나눈 값입니다(`test_close_relatives_are_not_called_fixed`, `test_a_key_body_in_another_layout_is_still_a_key`, `test_a_value_split_with_two_kinds_of_quotes_is_still_there`).

## 진짜 자료로 확인한 것(v0.5.0)

v0.4.0까지의 시험은 모두 통과했지만, 자료가 전부 우리가 만든 견본이었습니다. 이번에는 우리가 만든 공개 저장소 셋(Python, TypeScript, Rust)을 새로 받아 읽기만 했고, 나온 것을 하나씩 코드와 대조했습니다. 그 저장소에서 나온 문제는 여기에 적지 않고 주인에게만 알렸습니다.

### 견본과 진짜 자료에서 달랐던 것

| 무엇 | 견본에서는 | 진짜 자료에서는 | 어떻게 고쳤나 |
|---|---|---|---|
| Git | 새 Git(2.43)으로 만들고 새 Git으로 시험 | Ubuntu 22.04의 Git 2.34에는 우리가 쓰던 옵션 두 개가 없음. 하나 때문에 점검이 모두 실패했고, 다른 하나는 이력을 못 읽고도 "0건"으로 끝남 | 옛 Git에서도 되는 방법으로 읽음. Git이 오류를 내면 "일부 확인". `test_git_error_inside_gitleaks_is_not_zero` |
| 비밀값처럼 보이는 글자 | 넣어 둔 가짜 비밀값뿐 | 저장소에 든 파일의 SHA-256을 적어 둔 잠금 파일, 압축한 JavaScript의 코드 | 파일의 해시를 직접 계산해 같을 때만 "비밀값이 아님". `test_checksums_of_files_in_the_repo_are_not_secrets`, `test_minified_javascript_code_is_not_a_secret` |
| 코드 점검의 오탐 | 심어 둔 문제만 있어 0건 | 시험 코드의 `assert`가 1,265건. 상수만 넣는 명령, 글자를 견주기만 하는 줄도 문제로 나옴 | 발견마다 그 자리의 앞뒤를 다시 읽고, 증명되는 것만 까닭을 붙여 따로 둠. `test_code_context_only_says_what_the_file_proves` |
| 의존성 | 모두 버전이 적혀 있음 | 버전이 없는 줄과 개발용 패키지가 많음. 말없이 건너뛰고 "확인함"이라고 함 | 읽지 못한 것을 이름으로 적고 "확인 못 함". 개발용도 봄. `test_dependencies_that_were_not_read_are_named` |
| Dockerfile, Compose | 언제나 있음 | 없는 저장소에서 "확인함, 0건" | "볼 파일이 없음"으로 구분. `test_no_files_to_look_at_is_not_a_clean_result` |
| Semgrep의 SARIF | 문서를 보고 만든 파일. 제목과 심각도가 다 적혀 있음 | 규칙 이름이 곧 제목이고, 무시 주석으로 숨긴 것이 함께 들어 있고, 읽지 못한 파일이 따로 적혀 있음. 부르는 폴더에 따라 파일 위치가 달라짐 | 제목을 설명에서 만듦. 보지 못한 것은 "확인 못 함". 위치의 앞부분을 맞춤. `test_missing_is_not_gone_when_the_tool_could_not_see_it`, `test_running_the_tool_from_another_folder_is_the_same_problem` |

### 오탐이 얼마나 줄었나

| | v0.4.0 | v0.5.0 |
|---|---|---|
| 열린 발견 가운데 오탐(저장소 셋의 합) | 1,614건 | 281건 |

- 옮겨진 1,333건은 지우지 않고 "이 자리에는 해당 없음"에 까닭과 함께 남습니다. 사람이 다시 열 수 있습니다.
- 맞는 발견은 하나도 옮겨지지 않았습니다. 하나씩 이름으로 대조했습니다.
- 규칙을 끄거나 기대값을 낮추지 않았습니다. 0.4.0에 있던 시험 가운데 바꾼 것은 셋입니다. 둘은 더 엄격해졌습니다. 읽지 못한 폴더가 있는 자료는 "확인함"이 아니라 "일부 확인"입니다(`test_release.py`). 어디서 돌렸는지 적지 않은 SARIF가 앞 결과와 하나도 겹치지 않으면 앞의 문제는 "없어짐"이 아니라 "확인 못 함"이고, 같은 폴더라고 적혀 있을 때만 "없어짐"입니다(`test_browser_more.py`). 복원 시험 하나는 확인하는 자리가 다른 프로세스로 옮겨져 끼어드는 방법만 바꿨습니다.
- 남은 281건은 다른 파일까지 봐야 알 수 있거나 짐작이 섞이는 것이라 열어 두었습니다. 절반쯤은 "시험 코드" 표시가 붙어 뒤에 보입니다.
- 대조는 이 코드를 만든 AI가 했습니다. 사람이 다시 대조하지는 않았습니다.
- 놓친 것도 찾아봤습니다. 비밀값은 이력 전체에서 다른 방법으로 찾아 놓친 것이 없었고, 패키지 1,122개를 GitHub의 취약점 자료와 견줘 놓친 취약점이 없었습니다. 놓치고 있던 것은 위 표의 읽지 않은 의존성입니다.

### 진짜 Semgrep

Semgrep을 가상환경에 설치해 저장소마다 실제로 돌리고, 나온 파일을 넣고, 조건을 바꿔 다시 넣었습니다.

| 다시 돌린 조건 | 기대 | 결과 |
|---|---|---|
| 같은 조건으로 다시 | 남아 있음 | 남아 있음 |
| 무시 주석을 단 뒤 | 확인 못 함 | 확인 못 함과 까닭 |
| 다른 규칙 묶음으로 | 확인 못 함 | 모두 확인 못 함 |
| 저장소의 위 폴더에서, 절대 경로로 | 남아 있음 | 남아 있음 |
| 저장소의 위 폴더나 절대 경로로, 이어진 문제가 하나뿐일 때 | 확인 못 함 | 남은 하나는 남아 있음, 나머지는 확인 못 함. 이름만 같은 다른 파일일 수 있어서임 |
| 저장소의 맨 위에서 일부 폴더만 골라, 또는 파일 크기 한도를 낮춰 | 확인 못 함 | **없어짐**. SARIF에 흔적이 남지 않아 구분할 수 없음([TO_VERIFY.md](TO_VERIFY.md)의 한계) |

CodeQL은 디스크가 모자라 하지 않았습니다.

### 공식 기록과 대조한 지식센터

`update.py --check`를 CISA 누리집과 NVD에 직접 대고 실행했습니다(전에는 막혀 있었음). 새 취약점 4개를 넣었습니다. 기본 카드 1,797개의 날짜, 조치 기한, 랜섬웨어 표시, 약점 종류를 CISA의 파일과 스크립트로 견줘 모두 같았고, 새 카드 4개는 점수와 계산식까지 NVD와 같았습니다. 새 카드의 한국어 요약은 AI가 썼습니다.

### Git 두 가지

이 VM의 Git 2.34.1과, 따로 받아 둔 Git 2.56.1에서 점검 시험을 각각 돌려 모두 통과했습니다. 병합 커밋을 읽는 방법이 둘에서 다르기 때문입니다.

## 보안 검토(v0.5.0)

v0.4.0을 낼 때 내용을 받지 못한 자동 보안 검토 2건이 있었습니다. 같은 범위를 다시 검토해 나온 것을 고쳤습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험 |
|---|---|---|
| 다른 저장소를 점검하거나, 지문의 키가 다른(복원한) 프로젝트의 점검과 견주면 앞의 비밀값이 "고쳐짐"으로 보일 수 있었음 | 저장소와 키가 같을 때만 견줌 | `test_comparison_needs_the_same_repository_and_key` |
| 같은 백업을 두 번 복원하면 두 프로젝트의 키를 구분하지 못했음 | 복원마다 다른 이름을 붙임 | `test_restoring_twice_keeps_the_keys_apart` |
| 일부러 무겁게 만든 백업 하나로 서버가 오래 멈췄음 | 해 보는 일을 따로 띄운 프로세스에서 60초, 3GB 안에서 함. 넘으면 거부 | `test_restore_checks_every_record_and_has_a_time_limit`, `test_heavy_but_valid_records_are_quick` |
| AI가 잘못 부른 요청의 글이 기록에 그대로 남아, 그 안의 비밀번호가 보일 수 있었음 | 가린 뒤에 기록. 앞 버전의 기록도 올릴 때 가림 | `test_a_quoted_password_does_not_reach_the_call_log`, `test_upgrade_masks_what_the_ai_log_kept` |
| 프로젝트를 보관해도 AI 연결이 살아 있었음 | 보관할 때 끊음 | `test_archiving_ends_the_link_for_good` |
| 가린 뒤 이름이 같아진 두 자원 가운데 뒤의 것만 남아, 앞의 문제가 사라졌음 | 가장 나쁜 답을 남김 | `test_names_that_look_the_same_after_masking_keep_the_worst_answer` |
| 이름이 특이한 RBAC 바인딩을 버리고, 클러스터 전체의 `admin`과 `edit`를 세지 않았음 | 모두 셈 | `test_a_binding_with_an_unusual_name_is_not_dropped`, `test_who_has_the_whole_cluster` |
| 주소 몇 개만 뺀 네트워크 정책을 막는 정책으로 셌음 | 남은 주소가 넓으면 막는 정책이 아님 | `test_a_policy_with_a_small_hole_is_not_a_guard` |
| DB가 3306, 5432가 아닌 포트에서 돌면 열린 것을 놓쳤음 | DB가 실제로 쓰는 포트로 봄 | `test_the_port_a_database_really_uses_counts` |
| 다른 리전의 읽지 못한 자료가 공개된 S3 버킷과 루트 계정의 문제를 가렸음 | 읽은 자료의 답을 남김 | `test_a_later_region_that_read_nothing_does_not_hide_an_open_bucket` |
| 계정을 구별할 값이 없는 자료끼리 섞여 앞 계정의 문제가 사라졌음 | 겹치는 자원이 없으면 따로 보임 | `test_another_account_keeps_the_first_ones_problems` |
| 모르는 모양의 네이버 클라우드 규칙을 문제없음으로 셌음 | "확인 못 함" | `test_a_naver_rule_in_an_unknown_shape_is_not_called_fine` |
| 자원의 종류에 따라 이름 속의 IP와 토큰이 남았음 | 종류와 상관없이 모두 가림 | `test_every_kind_of_name_is_masked` |
| Docker 소켓이 든 폴더를 통째로 연결한 컨테이너를 놓쳤음 | 폴더도 봄 | `test_a_folder_that_holds_the_docker_socket_counts` |

## 독립 검토(v0.5.0)

다 만든 뒤에 이 코드를 처음 보는 검토자 둘(정확성, 보안. 둘 다 AI)이 저마다 재현하며 살폈습니다. 중요한 것만 정확성 10건, 보안 6건이 나왔고 서로 겹치는 것이 많았습니다. 대부분 v0.5.0에서 오탐과 "없어짐"을 고치며 새로 만든 결함이었습니다. **오탐을 줄이려고 "문제 아님"이라고 말하는 자리를 늘리면, 거기서 틀릴 자리도 함께 늘어납니다.** 그래서 "고쳐짐"은 그 자리를 이번에 정말 읽었을 때만 쓰도록 바꿨습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험 |
|---|---|---|
| 코드의 앞뒤를 보고 "이 자리에는 해당 없음"이라고 한 까닭이 옆 줄의 다른 호출의 것이거나, 바깥에서 받은 값이 든 명령에도 붙었음 | 규칙이 적은 바로 그 호출에서만 증명하고, 이름이 다시 정해지거나 바깥 값이 하나라도 들어가면 붙이지 않음 | `test_code_context_only_says_what_the_file_proves` |
| 버전을 지우거나, 패키지를 읽지 못하는 파일로 옮기면 취약점이 "고쳐짐"이 되었음 | 의존성을 적는 파일을 직접 읽어 점검기가 읽은 이름과 견줌 | `test_requirement_lines`, `test_a_package_that_disappeared_is_fixed_only_if_it_was_looked_for` |
| 열 수 없는 폴더, 빼고 본 폴더로 옮긴 파일, 하위 모듈, 깨진 Terraform·Kubernetes 파일의 발견이 "고쳐짐"이 되었음 | 읽지 못한 곳을 모두 남겨 두고 견줌 | `test_places_that_were_not_read_this_time_are_not_fixed`, `test_a_broken_config_file_is_not_fixed` |
| 도구를 다른 폴더에서 돌린 결과를 잇다가, 이름만 같은 다른 파일의 문제를 합치거나 보지 않은 폴더의 문제를 "없어짐"으로 셌음 | 가장 잘 맞는 자리가 하나뿐일 때만 잇고, 나머지는 "확인 못 함" | `test_another_folder_with_the_same_file_name_is_not_the_same_problem`, `test_a_run_in_one_folder_does_not_clear_the_others` |
| 알림이 많거나, 돌린 규칙이 모두 결과에 나오면 보지 못한 것을 알아채지 못했음 | 알림을 끝까지 읽고, 앞에서 돌린 규칙과 견줌 | `test_unknown_reasons_that_real_files_can_have` |
| DB의 포트를 읽지 못하면, 모두에게 연 DB 포트가 "고쳐짐"이 되었음. 사설망 하나만 뺀 네트워크 정책을 막는 것으로 보았음 | 알 수 없으면 "확인 못 함". 정책은 파드가 실제로 쓰는 주소로 봄 | `test_an_open_port_is_not_safe_when_the_database_was_not_read`, `test_whether_a_policy_lets_other_pods_in_is_seen_from_their_addresses` |
| 비밀값이 1,000개가 넘으면 점검 전체가 저장되지 않았음(0.4.0에도 있음) | Prism의 점검에는 그 한도를 쓰지 않음 | `test_a_repo_with_very_many_secrets_is_still_recorded` |
| 두 리전의 S3 자료가 어긋나게 읽히면 클라우드 화면이 열리지 않았음(0.4.0에도 있음) | 이 자료의 답으로 판단 | `test_the_other_region_that_answers_half_does_not_break_the_page` |
| 버전 없는 의존성의 줄을 그대로 적어, 주소 속의 비밀번호가 결과에 남았음 | 이름만 적음 | `test_requirement_lines` |
| 의존성 파일 한 줄, SARIF 파일 하나로 서버 전체가 수십 초 멈췄음 | 서버 밖의 프로세스에서 한도를 두고 읽음. 저장 잠금을 쥔 채로 풀지 않음 | `test_a_file_that_makes_the_check_slow_does_not_stop_the_server`, `test_many_results_and_long_notices_stay_quick` |
| 백업의 칸 하나를 비우면 다른 키의 지문끼리 견주어 "고쳐짐"이 되었음 | 빈 칸이면 복원한 프로젝트의 이름을 씀 | `test_a_backup_cannot_say_that_the_key_is_the_same` |
| 클라우드 자료에 메일 주소와 홈 폴더의 사용자 이름이 남았음 | 가림. 예전 수집기의 파일도 올릴 때 가림 | `test_names_of_people_are_not_written_down` |
| 파일을 읽는 동안 멤버에서 빠진 사람의 결과가 저장되었음 | 저장하기 바로 전에 다시 확인 | `test_someone_removed_while_the_file_is_read_cannot_save_it` |
| 그 밖의 작은 것: 거부한 AI 호출이 기록되지 않음, 예상하지 못한 오류의 답에 보안 헤더가 없음, 다른 따옴표가 든 비밀번호를 반만 가림, 잘못 누른 오탐 처리를 되돌리지 못함, 일부만 본 영역을 0건이라고 적음, `#/constructor` 주소에서 빈 화면 | 모두 고침 | `test_a_refused_deep_call_is_recorded`, `test_errors_carry_the_same_headers`, `test_a_password_with_the_other_quote_is_masked_whole`, `test_a_wrong_dismissal_of_a_checksum_can_be_taken_back`, `test_the_table_says_when_only_a_part_was_read` |

### 고친 뒤의 두 번째 검토

고친 코드를 새 검토자 둘(정확성, 보안. 둘 다 AI)에게 다시 보였습니다. 첫 검토에서 막은 길은 막혀 있었지만, 같은 뿌리의 결함이 더 나왔습니다. **사라진 발견을 "고쳐짐"이라고 하려면 그 자리를 정말 읽었다는 증거가 있어야 하는데, 점검기가 읽지 않은 것을 말해 주지 않는 경우가 생각보다 많았습니다.** 하나씩 막지 않고, 읽은 증거가 있을 때만 "고쳐짐"이라고 하도록 바꿨습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험(`tests/test_seen.py`) |
|---|---|---|
| 문제가 든 파일을 점검기가 말없이 건너뛰는 폴더(`dev`, `.github`)나 이름(`Dockerfile-prod`, `reqs.txt`, `.py`가 없는 실행 파일)으로 옮기면 "고쳐짐"이 되었음 | 그 폴더와 파일도 읽음. 읽지 못하면 까닭을 적고 "확인 못 함" | `test_moving_it_is_not_fixing_it`, `test_the_first_scan_reads_folders_that_tools_skip` |
| 값을 변수, 받지 않은 모듈, 이어 쓴 Compose 파일로 옮기면 "고쳐짐"이 되었음 | 값을 알 수 없는 자리가 새로 생겼으면 "확인 못 함" | `test_moving_it_is_not_fixing_it` |
| 앞의 발견을 고치면, 사람이 "오탐"이라고 한 것이 옆의 다른 발견으로 옮겨 갔음 | 이름을 함수, 문장의 모양, 자원으로 지음. 개수가 달라지면 다시 물음 | `test_a_decision_does_not_move_to_the_next_finding`, `test_a_line_above_changes_nothing` |
| 이름만 같은 다른 ZIP을 넣으면 앞의 발견이 모두 "고쳐짐"이 되었음 | 내용이 겹칠 때만 같은 프로젝트로 봄 | `test_two_zips_are_compared_by_what_is_in_them` |
| 읽을 권한이 없는 `.env`가 있어도 "확인함, 0건"이었음 | "일부 확인"과 파일 이름 | `test_files_without_permission_are_not_zero` |
| 모양이 비슷한 두 서비스의 SARIF를 차례로 넣으면 앞 서비스의 결정이 뒤 서비스로 넘어갔음. 이름에 괄호나 빈칸이 든 파일의 읽기 실패를 알아채지 못했음 | 확실하지 않으면 결정을 다시 물음. 이름의 모양과 상관없이 찾음 | `test_services_that_look_alike_do_not_share_decisions`, `test_unread_files_with_odd_names_are_not_gone` |
| 커밋된 비밀값이 `node_modules`, `package-lock.json`, `.svg` 같은 이름의 파일에 있으면 찾지 못하고 통과했음(0.4.0에도 있음) | Gitleaks의 기본 경로 예외를 뺌 | `test_no_path_is_left_out_of_the_secret_scan` |
| `requirements` 폴더에 든 계정 목록을 의존성 파일로 읽어, 그 낱말들이 결과와 보고서에 남았음 | 버전이 하나도 없는 글은 줄의 개수만 적음 | `test_a_list_of_words_is_not_copied_into_the_results` |
| 이름을 UTF-8로 적을 수 없는 파일이나 따옴표가 든 이름 하나로 점검이 실패했음. 비밀값이 4만 개면 정리에 8분이 걸렸음 | 이름을 바꿔 적음. 정리가 1초 안에 끝남 | `test_odd_file_names_do_not_lose_the_scan`, `test_many_secrets_are_removed_quickly` |
| 그 밖의 작은 것: 가리지 못하던 비밀번호 모양 다섯 가지, 네트워크 정책이 많은 클러스터에서 수집기가 1분, 망가진 백업으로 복원한 프로젝트의 결과 화면 오류 | 모두 고침 | `test_more_shapes_are_masked`, `test_many_network_policies_are_read_quickly` |

이 시험들은 고치기 전 코드에서 실패하는 것을 확인했습니다. 정말 고친 것까지 "확인 못 함"이 되지 않는지도 함께 시험합니다(`test_what_was_really_fixed_is_confirmed`).

### 세 번째 검토

두 번째로 고친 부분을 다시 새 검토자 둘에게 보였습니다. 중요한 것이 정확성 11건, 보안 4건 나왔습니다. 셋은 두 번째에서 고치며 새로 만든 것이고, 나머지는 같은 생각을 끝까지 밀고 가지 않아 남은 것이었습니다. **"이름이 같으면 같은 문제"라고만 보면, 같은 이름으로 더 나빠진 것을 놓칩니다.** 그리고 점검기는 폴더와 이름뿐 아니라 파일의 첫 글자를 보고도 말없이 건너뛰었습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험(`tests/test_moved.py`) |
|---|---|---|
| 이름에 `.zip`이 들었거나 `%PDF`로 시작하거나 UTF-16으로 적은 글 파일의 비밀값, 링크였다가 파일이 된 것을 말없이 놓쳤음(0.4.0에도 있음) | 따로 찾아 바꿔 적고 다시 봄 | `test_files_that_the_scanner_skips_are_read`, `test_a_link_that_became_a_file_is_read` |
| 비밀값을 규칙에 걸리지 않는 모양으로 바꾸거나 다른 파일로 옮기면 "고쳐짐"이 되었음 | 값이 지금의 소스에 글자 그대로 남았는지 봄 | `test_a_value_that_is_still_there_is_not_gone` |
| 인증서 파일(`.p12`) 하나를 오탐으로 하면 모든 인증서 파일이 오탐이 되었음(0.4.0에도 있음) | 파일의 내용으로 구별 | `test_two_certificates_are_two_findings` |
| 받아들인 뒤에 포트, 권한, 비밀번호, 명령이 바뀌어도 결정이 그대로 붙어 있었음 | 내용이 바뀌면 다시 물음 | `test_a_decision_is_asked_again_when_it_gets_worse`, `test_a_decision_stays_when_nothing_that_matters_changed` |
| 옮긴 발견이 세 번째 점검에서 "고쳐짐"이 되었음 | 마지막으로 나온 점검과 견줌 | `test_moved_stays_moved_at_the_third_scan` |
| 변수의 기본값, `locals`, `dynamic`, 다른 폴더의 `.tfvars`, Terragrunt, 모듈, YAML로 옮긴 것과, 문장을 바꾸며 다른 파일로 옮긴 코드가 "고쳐짐"이 되었음 | 풀지 못하는 자리로 셈. 같은 규칙이 다른 파일에 새로 나오면 옮긴 것으로 봄 | `test_writing_it_another_way_is_not_fixing_it` |
| 반대로 상관없는 파일에 변수가 하나 늘어도 정말 고친 것이 "확인 못 함"이 되었음 | 같은 폴더의 비슷한 자원, 같은 서비스만 봄 | `test_a_real_fix_next_to_other_changes_is_confirmed` |
| Trivy가 돌릴 때마다 다른 순서로 적어, 사람의 결정이 옆의 파드로 옮겨 갔음(두 번째에서 새로 생김) | 파일에 나온 순서로 번호를 붙임 | `test_twins_are_numbered_by_where_they_are` |
| `go.sum`의 체크섬을 비밀값으로 적었음(두 번째에서 새로 생김) | 파일 전체가 체크섬 목록일 때만 체크섬으로 봄 | `test_go_checksums_are_shown_as_checksums_only_in_a_real_list` |
| 0.4.0의 결정이 같은 줄로 온 다른 함수에 붙었음 | 커밋이 같을 때만 그대로 이음 | `test_old_names_are_carried_only_when_the_code_is_the_same` |
| 저장소의 위치를 다르게 적은 두 서비스의 SARIF에서 앞 서비스의 문제가 "없어짐"이 되었음 | 같은 폴더에서 돌린 결과끼리만 견줌 | `test_two_services_with_their_own_folder_do_not_close_each_other`, `test_an_empty_result_closes_only_when_the_place_is_known` |
| 파일 하나로 점검기가 메모리를 6.8GB까지 썼음. SARIF가 크면 저장하는 동안 다른 사람이 기다렸음 | 점검기마다 메모리 한도. 견주는 일을 빠르게 | `test_a_scanner_that_eats_the_memory_is_stopped`, `test_many_moved_results_do_not_hold_the_lock` |
| npm의 옛 잠금 파일에 적힌 주소 속 비밀번호와 `-r /home/이름/…`의 사용자 이름이 결과에 남았음 | 버전과 위치의 모양일 때만 적고 가림 | `test_the_home_folder_and_passwords_do_not_come_in_with_lock_files` |
| 0.4.0에서 올리다 멈추면 다시 올릴 수 없었고, 가린 원문이 DB 파일의 빈 곳에 남았음 | 이어서 올림. 올린 뒤 파일을 새로 적음 | `test_the_upgrade_can_be_run_again` |
| 그 밖의 작은 것: 커밋하지 않은 비밀값을 지워도 열려 있음, Dockerfile의 `RUN ["pip", …]`와 `uv add`를 읽지 못함, `*_FILE`로 적은 Docker secret을 쉬운 비밀번호로 봄, 낱말을 비밀번호로 가림 | 모두 고침 | `test_a_removed_file_that_was_never_committed_is_closed`, `test_packages_written_in_a_dockerfile`, `test_passwords_are_masked_and_plain_words_are_not` |

### 네 번째 검토

세 번째로 고친 부분을 다시 새 검토자 둘에게 보였습니다. 중요한 것이 정확성 8건, 보안 6건 나왔습니다. **문제가 있던 자리가 그대로 있는지, 사라졌는지를 나누지 않고 "가까운 곳"만 본 것이 가장 큰 까닭이었습니다.** 자리가 그대로면 그 안에서 고친 것이고, 사라졌으면 어디로든 옮겼을 수 있습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험(`tests/test_stays.py`) |
|---|---|---|
| Terraform의 값을 모듈이나 다른 폴더의 변수로 옮기면 "고쳐짐"이 되었음(세 번째에서 새로 생김). CloudFormation의 값을 파라미터로 옮겨도 같았음 | 자원이 사라졌으면 넓게, 그대로 있으면 그 자원과 이어진 자리만 의심 | `test_a_value_moved_far_away_is_not_fixed`, `test_a_fix_in_place_is_confirmed` |
| 커밋하지 않은 비밀값을 그대로 커밋하면 앞의 발견이 "고쳐짐"이 되었음(세 번째에서 새로 생김) | 커밋하지 않은 파일, 소스, 이력을 함께 견줌 | `test_a_secret_that_was_only_committed_is_not_gone` |
| Git이 없는 폴더와 ZIP에서는 비밀값의 모양만 바꿔도 "고쳐짐"이 되었음 | 파일에 든 낱말마다 지문을 만들어 앞의 지문과 견줌 | `test_a_value_without_history_is_looked_for`, `test_the_server_gives_the_scan_what_was_found_before` |
| 0.4.0에서 받아들인 결정과, 값이 변수·`tfvars`·모듈·권한 문서·차트의 values에 적힌 자리의 결정이, 값이 나빠져도 그대로 붙어 있었음 | 가리킨 곳의 값까지 봄 | `test_a_decision_is_asked_again_when_the_value_elsewhere_gets_worse` |
| 반대로 상태를 묻는 주소, 앱의 포트, 태그처럼 상관없는 것이 바뀌어도 결정이 무더기로 풀렸음 | 위험이 달라지는 칸만 봄 | `test_a_decision_stays_when_something_else_changed` |
| SARIF에서 한 줄만 같아도 다른 서비스를 같은 자리로 보았음. 위치를 적지 않는 도구는 한 번 어긋나면 계속 "확인 못 함"에 갇혔음 | 폴더가 다르게 적혀 있으면 둘 이상이고 절반은 맞아야 같은 자리 | `test_one_shared_line_does_not_make_two_services_one`, `test_a_tool_run_in_the_same_folder_can_say_gone` |
| 백업을 다른 컴퓨터에 복원하면 SARIF의 자리 이름이 겹쳐 "없어짐"이 되었음 | 자리의 이름을 무작위로 지음 | `test_places_do_not_meet_after_a_restore` |
| `go.sum`이라는 이름의 파일에 모듈 이름처럼 적은 키를 체크섬으로 보았음. 체크섬이 500건을 넘으면 나머지는 비밀값으로 적었음(세 번째에서 새로 생김) | 찾은 값이 해시 칸의 글자와 같을 때만. 건수의 제한을 없앰 | `test_a_key_written_as_a_go_module_is_found` |
| `postgres_pass`, `RABBITMQ_DEFAULT_PASS` 같은 이름의 비밀번호를 가리지 못했음(세 번째에서 새로 생김) | 앞의 낱말과 상관없이 가림 | `test_passwords_are_masked_whatever_comes_before` |
| 커밋했다가 지운 UTF-16 `secret.yaml`을 이력에서 말없이 놓쳤음 | 이력의 파일도 원래 이름으로 봄 | `test_a_deleted_secret_file_is_found_in_history_by_its_name` |
| 발견 1만 건이 한꺼번에 사라지면 저장하는 동안 다른 사람이 108초를 기다렸음(세 번째에서 새로 생김) | 견줄 것을 미리 나눠 둠. 발견 5만 건에서 5초 | `test_ten_thousand_vanished_findings_are_compared_quickly` |
| 점검기의 메모리 한도가 Gitleaks가 띄운 `git`을 세지 않았음. `.bandit`이라는 이름의 파일은 크기 한도를 지나쳤음(둘 다 세 번째에서 새로 생김) | 모두 셈 | `test_memory_of_a_child_made_by_another_thread_is_counted`, `test_scanner_settings_count_toward_the_limits` |

고친 것을 확인하려고 앞 검토자의 재현을 다시 돌리다가, 같은 뿌리의 것을 우리가 몇 가지 더 찾았습니다.

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험(`tests/test_stays.py`) |
|---|---|---|
| 변수의 기본값만 고치고 배포할 때 쓰는 `prod.tfvars`, `params.json`, `values-prod.yaml`은 그대로 두면 "고쳐짐"이 되었음(0.4.0에도 있음). 커밋하지 않은 `terraform.tfvars`도 같았음 | 기본값과 배포용 값이 다르면 "확인 못 함". 둘 다 고쳐야 "고쳐짐" | `test_changing_only_the_default_is_not_fixing_it`, `test_a_value_that_is_not_committed_is_noticed` |
| 매니페스트를 차트로 옮기고 나쁜 값을 `values-prod.yaml`에 두면 "고쳐짐"이 되었음 | 위와 같음 | `test_a_chart_whose_real_values_are_elsewhere_is_not_a_fix` |
| 취약한 패키지를 `requirements.txt`에서 설치 스크립트, 워크플로, `tox.ini`로 옮기면 "고쳐짐"이 되었음(0.4.0에도 있음) | 그 이름을 "확인 못 함"에 적음 | `test_a_dependency_moved_into_a_script_is_not_fixed` |
| 모듈 안의 첫 DB를 지우면, 거기에 한 결정이 다음 DB로 옮겨 갔음 | 모듈 안의 자원 이름까지 봄 | `test_a_decision_inside_a_module_stays_with_its_resource` |
| 컨테이너의 `/src`처럼 누구나 쓰는 위치가 적힌 두 서비스의 SARIF를 같은 폴더의 것으로 보았음 | 그런 위치는 증거로 치지 않음 | `test_a_place_everyone_uses_is_not_the_same_place` |

새 시험 파일을 고치기 전 코드에서도 돌려, 결함을 재현하는 시험이 거기서 실패하는 것을 확인했습니다.

### 다섯 번째 검토

네 번째로 고친 부분만 새 검토자 둘에게 한 번 더 보였습니다. 발행을 막는 것은 셋으로 정해 두었습니다. 비밀값이 새는 것, 고쳐지지 않은 약점을 "고쳐짐"이라고 하는 것, 0.4.0에서 되던 일이 안 되는 것입니다. 여기에 드는 것은 모두 고치고 관련 시험을 다시 돌렸습니다. **값이 자원 안에 없고 `locals`, 모듈의 `output`, 차트의 도우미를 거쳐 올 때, 그 끝까지 따라가 보지 않은 것이 가장 많았습니다.**

| 무엇이 문제였나 | 어떻게 고쳤나 | 시험(`tests/test_stays.py`) |
|---|---|---|
| 보안 그룹의 주소를 적은 변수에서 기본값만 지우면 "고쳐짐"이 되었음. `locals`, 모듈의 `output`, 모듈에 넘긴 값이 "모름"이 된 것도 같았음 | 자원이 쓰는 이름을 `locals`, `output`, 부르는 쪽까지 끝까지 따라가 그 자원의 자리로 셈 | `test_a_value_that_became_unknown_outside_the_resource_is_not_fixed`, `test_a_security_group_that_is_really_fixed_is_confirmed` |
| Terraform의 heredoc 안에 `/*`가 있으면 그 뒤의 자원을 모두 놓쳤음(네 번째까지 고치면서 생김) | 문자열과 heredoc을 구분해 읽음 | `test_terraform_text_is_read_without_its_comments` |
| 파일의 앞에 주석이 길면 발견에 다른 자원의 이름이 붙었음(네 번째까지 고치면서 생김) | 같은 글에서 줄을 셈 | `test_a_resource_is_named_right_below_long_comments` |
| 여러 문서가 든 YAML에서 하나만 차트로 옮기거나, 포트만 다른 Compose 파일로 옮기면 "고쳐짐"이 되었음. CloudFormation의 표, Kustomize의 조각, 차트의 도우미도 같았음 | 문서와 자원마다 있는지 봄. 같은 이름의 서비스는 다른 파일에서도 봄 | `test_a_value_that_became_unknown_outside_the_resource_is_not_fixed` |
| 설치 명령 옆에 적힌 비밀번호를 패키지 이름으로 알고 저장했음(네 번째까지 고치면서 생김) | 앞에서 패키지로 알려진 이름만 남기고 나머지는 개수만 적음 | `test_words_beside_an_install_command_are_never_kept` |
| 한 파일에서 200줄까지만 찾아, 그 뒤에 남은 비밀값이 "고쳐짐"이 되었음(네 번째까지 고치면서 생김) | 줄 수의 제한을 없앰 | `test_every_leftover_value_in_one_file_is_found` |
| Git이 없는 폴더에서 비밀값을 `${이름:-값}`이나 `-p값`으로 바꾸면 "고쳐짐"이 되었음 | 앞뒤에 붙은 글자를 뗀 것도 견줌 | `test_a_value_with_letters_around_it_is_still_there` |
| Dockerfile에서 따옴표 안의 `#` 뒤를 주석으로 보아 설치 명령을 놓쳤음 | 따옴표를 구분함 | `test_a_hash_inside_quotes_is_not_a_comment` |
| 빌드 서비스가 늘 쓰는 위치(`/home/vsts/work/1/s`)가 적힌 두 서비스의 SARIF를 같은 폴더의 것으로 보았음 | 그런 위치는 증거로 치지 않음 | `test_the_folder_of_a_build_service_is_not_the_same_place` |

이 시험들도 고치기 전 코드에서 실패하는 것을 확인했습니다(정말 고친 것이 "고쳐짐"으로 남는지 보는 4개는 전에도 통과). 이 뒤로 새 검토는 하지 않았습니다. 고친 것은 검토자가 쓴 재현과 위의 시험, 마지막 전체 시험으로 확인했습니다.

마지막 전체 시험도 처음에는 1,171개 가운데 4개가 실패했습니다. 하나는 진짜 결함이었습니다. 커밋하지 않은 파일이 없는 저장소에서 그 칸이 "해당 없음"이 아니라 "확인 못 함"으로 보였고, 고쳤습니다(`test_shop_full_story`). 하나는 위에 적은 SARIF의 시험입니다. 둘은 아무렇게나 만든 가짜 비밀값을 Gitleaks가 찾지 않아 까닭 없이 실패한 것이라, 규칙이 꼭 찾는 값만 만들게 했습니다. 고친 뒤에 전체를 다시 돌렸습니다.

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

v0.3.0에서 막혀 있던 CISA 누리집과 NVD에서 바로 받는 것은 v0.5.0에서 확인했습니다. 카드의 한국어 요약은 AI가 옮기고 스크립트로 원본과 대조했으며, 사람이 모두 읽지는 않았습니다.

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

### 점검, 서버, 화면(v0.7.0)

v0.6.0과 v0.7.0을 번갈아 다섯 번씩 쟀습니다. 값은 가운데 값(가장 작은 값~가장 큰 값)입니다. 두 버전의 범위가 겹치면 "오차 안"이라고 적고, 나아졌다고 하지 않습니다. Ryzen 7 5800H의 가상 CPU 4개, RAM 7.9GB인 개발 VM이고, **잴 때 다른 창(다른 제품의 서버와 브라우저, firefox)이 함께 떠 있었습니다.** 우리 시험은 돌리지 않았습니다.

| 잰 것 | v0.6.0 | v0.7.0 | 견줌 |
|---|---|---|---|
| 작은 저장소(파일 12개): 전체 | 5.17초(4.86~5.18) | **3.72초**(3.65~3.83) | 28% 줄어듦 |
| 점검기 / 우리 몫 | 2.53 / 2.63초 | 2.44 / **1.31초** | 오차 안 / 50% 줄어듦 |
| 보통 저장소(600개): 전체 | 11.02초(10.92~11.47) | 10.49초(10.30~11.17) | 오차 안 |
| 점검기 / 우리 몫 | 5.97 / 5.05초 | 6.27 / 4.26초 | 오차 안 / 16% 줄어듦 |
| 큰 저장소(9,000개): 전체 | 69.57초(69.08~72.91) | 72.72초(71.51~75.36) | 오차 안 |
| 점검기 / 우리 몫 | 38.59 / 31.25초 | 39.17 / 33.54초 | 오차 안 / **7% 늘어남** |
| 메모리의 가장 높은 값(작은 / 보통 / 큰) | 203 / 222 / 390MB | 206 / 227 / 383MB | 오차 안 |
| 서버가 뜨는 시간 | 1.42초 | 1.65초 | 오차 안 |
| 쉴 때 CPU / 메모리 | 0.17% / 90.8MB | 0.17% / 91.6MB | 오차 안 |
| 결과 화면이 뜨는 시간 | 0.28초 | 0.31초 | 오차 안 |

- 작은 저장소에서 줄어든 것은 기다리는 방법을 바꾼 덕입니다. 프로그램이 끝났는지 늘 0.1초마다 들여다보던 것을, 처음에는 자주 보고 오래 걸리면 0.1초마다 보게 했습니다. Git을 여러 번 부르는 작은 저장소에서 크게 줄었습니다.
- 큰 저장소에서 우리 몫이 는 것은 새로 보는 것 때문입니다. 스킬을 읽고, 파이썬 코드에서 점검기가 알아보지 못하는 모양을 셉니다. 파일을 두 번 풀지 않게 줄였지만 다 갚지는 못했습니다. 정확함을 위해 그대로 두었습니다.
- 가장 큰 병목은 여전히 Bandit입니다(큰 저장소에서 23초). 우리 코드가 아닙니다.
- 모든 회차의 값은 [bench/results/v0.7.0-speed.json](../bench/results/v0.7.0-speed.json)에 있습니다. 잰 명령: `python -m bench.speed --out 폴더 --rounds 5 --src v0.6.0=폴더 --src 새것=폴더`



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

### 그래프(v0.5.0)

Ryzen 7 5800H의 가상 CPU 4개, RAM 7.7GB, GPU 없음. v0.4.0과 v0.5.0을 같은 컴퓨터에서 한 번씩 번갈아 열어 견줬습니다. 합성 자료이고, 새 창에서 주소로 바로 열어 앱과 글꼴까지 새로 받습니다. 값은 중앙 / 가장 느림(ms)입니다.

| 조건 | 횟수 | 서버 | v0.4.0 | v0.5.0 |
|---|---|---|---|---|
| 한가할 때 | 20 | 60대 | 677 / 713 | **350 / 404** |
| 한가할 때 | 20 | 150대 | 723 / 883 | **370 / 467** |
| CPU 2개만 쓰게 | 12 | 60대 | 778 / 830 | **426 / 485** |
| CPU 2개만 쓰게 | 12 | 150대 | 807 / 860 | **462 / 674** |
| CPU 2개, 다른 일로 바쁨(부하 약 8) | 10 | 60대 | 1,033 / 1,143 | **819 / 850** |
| CPU 2개, 다른 일로 바쁨(부하 약 8) | 10 | 150대 | 1,116 / 1,313 | **898 / 980** |

- 목표 1초를 모든 조건에서 지켰습니다. **아래의 3.2초와 바로 비교하면 안 됩니다.** 그 값은 더 느린 다른 VM에서 잰 것이고, 이 VM에서는 v0.4.0도 가장 바쁠 때 1.0~1.1초였습니다. 줄어든 크기는 위 표의 같은 줄에서만 볼 수 있습니다.
- 어디서 시간이 들었나: React가 "불러오는 중"을 한 번 보이면 다음 그림을 0.3초 뒤로 미루는 것(화면이 깜박이지 않게 하는 기능), 앱을 다 받은 뒤에야 자료를 묻던 것, 틀과 메뉴와 화면을 세 번에 나눠 그리던 것, 서버가 화면 파일을 하나씩 읽어 주던 것(한 번 열 때 CPU 약 240ms, 지금 90ms)이었습니다.

### 그래프(v0.4.0, 개발 VM)

AMD Ryzen 5 3600의 가상 CPU 2개, RAM 3.8GB, GPU 없음. 다른 작업이 함께 돌아 VM이 바빴습니다(부하 8~9). 그래서 두 버전을 한 번씩 번갈아 20번 열어 견줬습니다. 서버 60대인 합성 자료이고, 새 창에서 주소로 바로 열어 앱과 글꼴까지 새로 받습니다.

| 첫 표시, 새 창에서 바로 열기 | 가장 빠름 | 중앙 | 평균 | 가장 느림 |
|---|---|---|---|---|
| v0.3.0 | 2,403ms | 4,237ms | 3,994ms | 5,645ms |
| v0.4.0 | 1,638ms | 3,200ms | 2,909ms | 3,495ms |

- 약 4분의 1이 줄었지만 **목표 1초에는 미치지 못했습니다.** 그래프 라이브러리를 빼고, 앞의 답을 기다리지 않고 자료를 함께 받게 했습니다. 남은 시간은 앱과 글꼴(2MB)을 받아 처음 그리는 데 쓴다고 짐작했는데, v0.5.0에서 재 보니 다른 까닭이 더 컸습니다(위).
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

# HackNyang SAC · Prism · 프리즘

**수정됐다는 주장과 실제로 확인한 증거를 나란히 보여 줍니다.**

[다운로드 v0.7.2](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/releases/tag/v0.7.2)　·　Ubuntu 22.04 / 24.04　·　[English](README.en.md)

**빠른 시작**　Python 3.12 가상환경에 requirements.lock을 해시 검사와 함께 설치하고 prism setup의 허용 경로를 확인하세요.

견본 결과와 시험 변경을 대조해 제품 수정과 판정 기준 완화를 구분하세요.

<p align="center"><img src="docs/screenshots/results.png" width="620" alt="HackNyang SAC · Prism · 프리즘 — 수정됐다는 주장과 실제로 확인한 증거를 나란히 보여 줍니다."></p>

<details>
<summary><strong>설치 파일과 SHA-256</strong></summary>

#### [v0.7.2](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/releases/tag/v0.7.2) · 2026-12-30 UTC

- [sac-prism-0.7.2.tar.gz](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/releases/download/v0.7.2/sac-prism-0.7.2.tar.gz)  
  SHA-256 `b80d384952e119e84cc1ee0604cf2e7add95ed3f65ce29900c42faf22736ae7c`

[SHA256SUMS](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/releases/download/v0.7.2/SHA256SUMS)

실행 전 받은 파일의 SHA-256을 위 값과 대조하세요.

</details>

<details>
<summary><strong>검증 결과와 한계 · 개발 기록</strong></summary>

자동 시험 1,906건과 두 Ubuntu 판에서 설치·갱신·복귀를 확인했습니다. 실제 클라우드와 처리량은 별도 검증이 필요합니다.

[설치·사용](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/blob/129c93cbc3d609d72e52312fb569012ee90687e2/README.md) · [검증](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/blob/129c93cbc3d609d72e52312fb569012ee90687e2/docs/VERIFICATION.md) · [개발 기록](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/blob/129c93cbc3d609d72e52312fb569012ee90687e2/CHANGELOG.md) · [계획·남은 검증](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/blob/129c93cbc3d609d72e52312fb569012ee90687e2/docs/TO_VERIFY.md)

</details>

---

> **상세 사용법과 개발 기록**

<img src="docs/brand/prism.png" alt="무지개 고글을 쓰고 프리즘을 든 하얀 냥이, 프리즘" width="132">

# HackNyang SAC Prism

**"고쳤다"는 말에 증거가 있는지 확인하는 도구입니다.** 말뿐인 것, 시험으로 확인된 것, 실제 서버까지 간 것을 나눠 보여 줍니다.
증거가 없으면 통과가 아니라 "확인 못 함"이라고 합니다. 마지막 결정은 사람이 합니다.
내 컴퓨터(Ubuntu 22.04, 24.04)에서만 돌고, AI 계정이나 다른 제품이 없어도 됩니다.

증거를 확인하는 일:

- 다른 점검 도구나 사람이 찾은 문제(SARIF)를 넣고, "고쳤다"고 적은 것마다 **같은 시험이 고치기 전에는 실패하고 고친 뒤에는 통과했는지** 봅니다.
- 노출된 비밀값의 교체, 새 이미지, 서버 배포, 재검증 근거를 모아 C1~C6을 판정합니다. 한 서버라도 이전 이미지면 그렇다고 합니다.
- 다시 점검했을 때 그 자리를 이번에 정말 읽었을 때만 "고쳐짐"이라고 합니다. 드문 예외는 [한계](docs/TO_VERIFY.md)에 적었습니다.
- 배포한 뒤에는 web, app, db마다 선언, 밖에서 보이는 모습, 서버에서 도는 모습을 나란히 비교합니다.
- 소유자가 승인한 사이트를 밖에서 정해진 항목만 확인하고, 소유자가 직접 모은 서버 자료와 비교합니다.
- AWS, Kubernetes, 네이버 클라우드의 실제 설정을 소유자가 읽기 권한으로 모아 올리면 위험한 설정을 찾고, 고친 뒤 다시 올리면 정말 고쳐졌는지 보여 줍니다.

살펴볼 자리를 모으는 일:

- 널리 쓰는 점검기(Gitleaks, Trivy, Bandit)와 Prism 규칙으로 비밀값, 의존성 취약점, Python 코드, Dockerfile·Compose·Terraform 설정, AI 도구에 주는 파일을 읽어 **살펴볼 줄**을 보여 줍니다. 문제인지는 사람이 읽고 정합니다.
- AI의 의견을 함께 볼 수 있습니다. 사람이 확인하기 전에는 판정과 할 일의 순서를 바꾸지 않습니다.
- 세상에서 실제로 공격에 쓰인 취약점 1,867개를 카드로 배우고, 내 점검에서 나온 것과 이어 봅니다(취약점 지식센터). 인터넷 없이 열립니다.

![점검 결과 화면. 먼저 할 일 다섯 개를 정해진 순서로 보여 준다](docs/screenshots/results.png)

### 못 하는 것

- **숨은 약점을 대신 찾아 주지 못합니다.** 우리의 다른 제품에 써 봤더니, 이미 확인된 약점 51개 가운데 스스로 찾은 것은 0개였습니다. 보여 준 경고는 72건을 읽었는데 진짜가 0건이었습니다. 권한 확인을 빠뜨린 것처럼 뜻을 알아야 보이는 문제는 사람이나 다른 점검으로 찾아서 넣으세요.
- **아무 형식의 시험 결과나 읽지 못합니다.** pytest와 Node의 실패 글만 알고, 결과를 근거 파일로 바꿔 주는 도구는 pytest만 됩니다. 시험은 제품 코드와 다른 폴더(`tests` 등)에 있어야 합니다. 다른 도구의 것은 정말 고쳤어도 "사람이 봐야 함"으로 남습니다. 다른 제품의 "고쳤다" 10건을 넣었을 때 시험으로 확인된 것은 0건이었습니다.
- **넣은 파일이 진짜인지, 그 시험이 문제를 제대로 겨누는지 보증하지 못합니다.** "검토 가능"은 사람이 볼 준비가 됐다는 뜻이고, 안전하다는 뜻이나 승인이 아닙니다.
- **시간을 줄여 주는지는 아직 재지 않았습니다.**

어떻게 쟀는지는 [실증 기록](docs/FIELD_TEST.md)에 있습니다.

Prism이 하지 않는 것: 취약점을 실제로 뚫어 보기, 로그인 시도, 비밀번호 추측, 찾은 비밀번호나 키가 유효한지 시험하기, 점검 대상의 코드 실행이나 빌드, 서버나 클라우드 접속, 설정 자동 수정.

## 설치

필요한 것: Python 3.12(`python3.12-venv` 포함), Git 2.34 이상, 디스크 여유 4GB 이상(점검기와 취약점 DB가 약 2.1GB). `sudo`는 쓰지 않습니다.

[릴리스](https://github.com/hacknyang-back/Security-Assessment-Center-SAC/releases/latest)에서 `sac-prism-버전.tar.gz`와 `SHA256SUMS`를 **새 빈 폴더**에 받습니다(예전 버전 파일이 함께 있으면 아래 명령이 멈춥니다). 화면이 빌드되어 있어 Node가 필요 없습니다.

```bash
sha256sum -c SHA256SUMS
tar xzf sac-prism-*.tar.gz && cd sac-prism-*/
python3.12 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
.venv/bin/python -m prism setup --allow ~/projects --admin 내이름
.venv/bin/python -m prism start
```

저장소를 직접 받았다면 `setup` 전에 화면을 빌드합니다(Node 24): `(cd web && npm ci --ignore-scripts && npm run build)`

- `--allow`는 Prism이 읽어도 되는 상위 폴더입니다. 여러 번 적을 수 있습니다. 홈 전체, `.ssh`, `.aws` 같은 폴더는 받지 않습니다.
- 비밀번호는 `setup`이 물어봅니다(10자 이상).
- 주소는 http://127.0.0.1:18730 입니다. 이미 쓰는 포트면 `setup --port 번호`로 바꿉니다.
- 처음 로그인한 뒤 **설정**에서 "점검기 내려받아 설치"와 "취약점 DB 받기"를 누릅니다. Prism이 인터넷을 쓰는 것은 이 두 버튼과, 승인한 사이트의 외부 확인을 시작할 때뿐입니다(지식센터의 원문 링크는 누르면 브라우저가 엽니다). 터미널에서는 `python -m prism tools install`과 `tools db`입니다.

Prism이 VM에 있고 브라우저가 Windows에 있으면 Windows 터미널에서 아래를 실행한 채로 같은 주소를 엽니다. VS Code Remote SSH를 쓰면 "포트" 탭에서 18730을 전달해도 됩니다.

```bash
ssh -L 18730:127.0.0.1:18730 사용자@VM주소
```

### 이전 버전에서 올리기

자료는 데이터 폴더에 따로 있으므로 프로그램 폴더만 바꿉니다. 처음 시작할 때 데이터베이스에 새 표가 더해집니다. 이전 버전으로 되돌릴 수 있게 **먼저 [백업](#데이터-폴더와-백업)하세요.**

1. 이전 폴더에서 `.venv/bin/python -m prism stop`을 실행하고 백업합니다.
2. 새 릴리스를 새 빈 폴더에 받아 풀고, 위 명령에서 `setup`만 빼고 실행합니다. 허용 폴더, 사용자, 점검기는 그대로 씁니다.
3. 새 버전은 앞 버전이 세지 않던 자리(0.6.0은 노트북 등, 0.7.0부터는 다른 이름으로 부른 위험한 기능 등)를 셉니다. 0.6.0이나 0.5.0에서 올린 뒤 처음 하는 비교에서는 정말 고친 것도 "이번에 확인 못 함"일 수 있습니다. **코드를 바꾸기 전에 한 번 다시 점검해 두면** 그다음 비교부터는 그런 일이 없습니다.
4. 0.4.0에서 올렸다면 **코드를 바꾸기 전에 한 번 다시 점검하세요.** 0.4.0에서 "오탐"이나 "받아들임"으로 정한 설정과 코드의 문제는, 그때와 같은 커밋을 점검했을 때 그대로 이어집니다. 0.4.0은 정할 때의 내용을 남기지 않아서, 커밋이 달라졌거나 Git 저장소가 아니면 같은 내용인지 알 수 없어 다시 묻습니다. 앞에서 적은 까닭은 감사 기록에 남아 있습니다.

## 실행과 종료

```bash
.venv/bin/python -m prism status     # 상태와 주소
.venv/bin/python -m prism restart
.venv/bin/python -m prism stop
.venv/bin/python -m prism logs --lines 100
```

화면 없이 한 번만 점검하려면(저장하지 않음):

```bash
.venv/bin/python -m prism scan --source ~/projects/shop --image ~/projects/shop.tar
```

## 처음 쓰는 순서

1. **프로젝트**를 만들고 **점검하기**에서 폴더(또는 zip, Git bundle)와 이미지 파일(`docker save 이미지 -o shop.tar`)을 고릅니다.
2. **점검 결과**의 "먼저 할 일"부터 고칩니다. 비밀값은 이력을 지우는 것보다 값을 교체하는 것이 먼저입니다.
3. **검토 범위**에서 목표 커밋, 이미지, 서버를 정합니다. 점검한 값에서 가져옵니다.
4. **근거**에서 교체 기록을 남기고, 서버마다 `docker inspect 컨테이너 > app-a.json` 결과와 재검증 결과를 올립니다. inspect를 실행한 시각은 파일 저장 시각으로 채워지니, 다른 서버에서 복사해 온 파일이면 맞는지 확인하세요.
5. **판정과 결정**에서 C1~C6을 보고 승인하거나 보류합니다. 나중에 배포가 달라지면 무엇을 다시 확인해야 하는지 알려 줍니다.

연습하려면 이름이 `shop-demo`인 "수업용 예제" 프로젝트를 만들고 목표 커밋 `c2`, 이미지 `img2`, 서버 `app-a, app-b`로 범위를 정한 뒤 `tests/fixtures/lesson/01.json`부터 차례로 넣어 보세요.

## AI 스킬과 지시 파일

점검한 저장소에 AI 도구가 읽는 파일이 있으면 **점검 결과**에 "AI 스킬·지시 파일" 줄이 하나 생깁니다. 파일을 실행하지 않고 읽기만 합니다.

- 보는 것: `SKILL.md`와 그 폴더의 모든 파일, 에이전트와 명령, 훅, MCP 설정, `CLAUDE.md`·`AGENTS.md`·`.cursorrules` 같은 지시 파일, 그리고 이 파일들이 부르는 저장소 안의 스크립트.
- 찾는 것: 저절로 도는 명령, 받아서 바로 실행하는 것, 눈에 보이지 않게 가린 글, 비밀값이나 홈 폴더의 열쇠를 읽는 것, 밖으로 보내는 것, 안전 설정을 끄라는 지시, 설명에 없는 일을 하는 스크립트.
- 딸린 파일까지 묶은 해시를 남깁니다. 다음 점검에서 하나라도 달라지면 "바뀜"이라고 하고, 열지 못한 파일이 있으면 "확인 못 함"이라고 합니다.

**Prism은 찾아서 알릴 뿐, 스킬이 실행되는 것을 막지는 못합니다.** 그리고 "악성"이라고 정하지 않습니다. 무엇을 하는 줄인지 보여 드리니, 쓸지는 사람이 읽고 정하세요.
**아무것도 나오지 않은 것이 안전하다는 뜻도 아닙니다.** 검사 규칙을 모르는 쪽이 새로 쓴 예시로 처음 채점했을 때, 위험한 줄 80개 가운데 40개만 맞혔습니다. 찾기 쉬운 "저절로 도는 명령"을 빼면 55개 가운데 15개뿐이었습니다. 고친 뒤 같은 예시에서는 51개를 맞히지만, 처음 보는 수법에서는 앞의 숫자에 더 가까울 수 있습니다. 채점표는 [docs/VERIFICATION.md](docs/VERIFICATION.md)에 있습니다.

## 배포된 사이트와 서버 비교

내가 소유했거나 소유자의 승인을 받은 사이트에만 쓰세요. 순서는 상관없고, 채우지 않은 칸은 "확인 안 함"으로 남습니다.

1. **선언**: Compose, Terraform, Dockerfile이 있는 소스를 점검하면 채워집니다.
2. **서버 자료**: 화면에서 수집기를 내려받아 읽어 본 뒤 서버에서 직접 실행하고(`python3 collect_host.py > host.json`), 결과를 눈으로 확인해 올립니다. 환경 변수는 이름만 적고 값은 적지 않습니다.
3. **사이트 외부 확인**: 네 가지를 모두 통과해야 시작합니다. 하나라도 빠지면 점검하지 않습니다.
   - 승인 기록: 주소, 소유자, 승인한 사람, 연락처, 기간, 허용한 항목, 요청 한도(최대 30회)
   - 소유 확인: Prism이 만든 값을 사이트의 `/.well-known/prism-owner.txt`나 DNS TXT 기록에 올립니다. 확인할 때마다 다시 봅니다.
   - 사업자 정책: 네이버 클라우드는 사전 협의가 필요합니다. AWS는 허용 서비스 목록에 없으면 협의 기록이 필요합니다.
   - 주소 안전: 클라우드 메타데이터 주소는 언제나 거부합니다. 내부망은 그 IP를 승인 기록에 따로 적어야 합니다.
4. **3티어 비교**: 서비스와 컨테이너가 web, app, db 중 무엇인지 정해 저장하면 세 칸과 서로 다른 점이 나옵니다.

![3티어 비교 화면. 적은 것, 밖에서 본 것, 서버에서 본 것을 나란히 둔다](docs/screenshots/tiers.png)

외부 확인이 보는 것은 HTTPS 인증서, 보안 헤더, 쿠키 속성, `.git`·`.env`·Compose 파일의 공개 여부, DB 포트 네 개와 앱 포트 하나에 연결되는지뿐입니다. 연결되지 않은 포트는 그 시각, 그 위치에서 그랬다는 뜻입니다.

## 클라우드와 클러스터

내 계정이나 관리하는 클러스터에만 쓰세요. Prism은 클라우드에 접속하지 않고 접속 키를 묻지 않습니다. 공식 명령을 이미 쓰고 있는 내 컴퓨터에서 수집기를 직접 실행하고, 결과 파일만 올립니다.

1. **배포된 모습 > 클라우드 자료**에서 수집기와 읽기 권한 정책을 내려받아 읽어 봅니다.
2. 읽기 권한만 있는 역할이나 계정으로 아래 가운데 하나를 실행합니다.

   ```bash
   python3 collect_cloud.py aws --region ap-northeast-2 > aws.json
   python3 collect_cloud.py k8s > k8s.json
   python3 collect_cloud.py ncp --region KR --ncloud ./cli_linux/ncloud > ncp.json
   ```

3. 결과를 눈으로 확인하고 올립니다. 저장하기 전에 무엇이 보이는지 먼저 나옵니다.
4. 고친 뒤 같은 이름으로 다시 올리면 문제마다 "고쳐짐", "남아 있음", "처음 나옴", "확인 못 함"이 붙습니다.

보는 것은 DB와 관리 포트를 모든 주소에 연 방화벽, 공개된 DB와 저장소, 백업과 암호화, 루트 계정의 보호, 파드의 위험한 권한 같은 정해진 항목입니다. 무엇을 보지 않는지도 화면에 함께 나옵니다. AWS의 보안 그룹과 RDS는 Terraform에 적은 것과 실제가 다른지도 견줍니다.

## 다른 도구의 결과와 AI 의견

- **다른 도구의 결과**: SARIF 파일을 넣으면 같은 문제끼리 묶고, 같은 도구의 결과를 다시 넣으면 앞 결과와 비교합니다. 사람이 "실제 문제로 확인함"을 누른 것만 먼저 할 일에 들어갑니다. 고쳤다고 적고 도구가 다시 적지 않아도 "검토 가능"이 되지는 않습니다. 고치기 전과 뒤에 같은 시험을 pytest로 돌린 결과(JUnit)를 `scripts/regression_evidence.py`로 바꿔 근거 화면에 넣으면, 시험으로 확인된 것과 말뿐인 것을 나눠 보여 줍니다. 앞뒤는 서로 다른 폴더에서, 시험 폴더를 똑같이 맞춰 놓고 돌립니다(차례는 `--help`에 있습니다). 시험 폴더나 `conftest.py`, pytest 설정이 앞뒤로 다르면 "사람이 봐야 함"입니다. Prism이 시험을 돌리지는 않습니다.
- **AI 의견**: 처음에는 꺼져 있습니다. 켜면 내가 쓰는 AI 프로그램(MCP를 쓰는 Claude Code 등)이 이 컴퓨터 안에서 프로젝트 하나의 내용을 읽을 수 있습니다. 무엇이 넘어가는지 켜기 전에 그대로 보여 주고, 비밀값은 가립니다. **읽은 내용은 그 AI 프로그램이 자기 회사 서버로 보냅니다.** Prism이 직접 보내는 것은 없습니다. AI의 의견은 의견일 뿐이며 판정을 바꾸지 않습니다.

## 취약점 지식센터

왼쪽 메뉴의 **배우기 > 취약점 지식센터**입니다. 프로젝트를 만들지 않아도 열립니다.

- **해설 카드 100개**는 널리 알려진 사건을 공격 흐름, 취약한 코드와 고친 코드, 흔적과 탐지, 막는 법까지 풀어 썼습니다. "한 단계씩 보기"를 누르면 공격이 이어지는 순서대로 넘겨 볼 수 있습니다.
- **기본 카드 1,797개**는 CISA의 실제 공격 목록(KEV)의 나머지 전부입니다. 공식 기록과 한 줄 요약만 있고 해설은 아직 없습니다.
- 연도 막대나 "2026 특이점"의 달을 누르면 그때의 카드만 나옵니다. 고른 조건은 주소에 남으므로 그대로 저장하거나 보낼 수 있습니다.
- 점검에서 나온 CVE가 카드에 있으면 **점검 결과**와 **발견과 조치**에 카드 링크가 붙습니다. "실제 공격에 쓰임"은 세상에서 공격에 쓰인 기록이 있다는 뜻이고, 내 서비스가 뚫린다는 뜻은 아닙니다. 카드의 공격 조건과 맞춰 보세요. 표시가 없다고 안전하다는 뜻도 아닙니다.

자료는 2026년 12월 23일의 목록이고 새 릴리스에서 함께 바뀝니다. 직접 갱신하려면 프로그램 폴더에서 아래를 실행합니다. 이때만 CISA, NVD, GitHub에 접속하고, 새로 생긴 카드는 한국어 요약이 없어 영어 설명이 나옵니다.

```bash
python3 prism/knowledge/tools/update.py --check   # 무엇이 달라지는지만 보기
python3 prism/knowledge/tools/update.py && python3 prism/knowledge/tools/validate.py
.venv/bin/python -m prism restart
```

자료의 출처와 이용 조건은 [prism/knowledge/SOURCES.md](prism/knowledge/SOURCES.md)에 있습니다.

## 화면의 디자인

오른쪽 위의 단추로 클래식, 엠버, 아레나, 한 화면 가운데 고릅니다. 처음은 클래식입니다. 밝은 화면과 어두운 화면도 고를 수 있고, 고른 것은 그 브라우저에만 남습니다. 모양만 바뀌고 내용과 기능은 같습니다.

![Trust Center를 네 디자인으로 본 모습. 위 왼쪽부터 클래식, 엠버, 아레나(어두움), 한 화면(어두움)](docs/screenshots/designs.png)

## 데이터 폴더와 백업

모든 자료는 `~/.local/share/prism`에 있습니다(`PRISM_HOME`으로 바꿀 수 있음).

| 경로 | 내용 | 백업 |
|---|---|---|
| `prism.db`(와 `-wal`, `-shm`) | 프로젝트, 발견, 근거, 판정, 결정, 승인 기록, 외부 확인, 서버와 클라우드 자료, 다른 도구의 결과, AI 의견 | 필요 |
| `keys/` | 프로젝트별 비밀값 지문 키. 없으면 예전 발견과 새 점검의 값을 이어 볼 수 없습니다 | 필요 |
| `imports/` | 반입한 파일의 원본(환경 변수와 라벨 값은 지움) | 필요 |
| `config.json` | 허용 폴더와 포트 | 필요 |
| `tools/`, `trivy-cache/` | 점검기와 취약점 DB(약 2.1GB). 다시 받을 수 있습니다 | 선택 |

**프로젝트 하나**는 **관리 > 프로젝트** 화면의 "백업 받기"로 내려받고, 같은 화면의 "백업에서 복원"으로 다시 넣습니다. 복원은 언제나 새 프로젝트로 만들어 지금 자료를 덮어쓰지 않습니다. 계정과 지문 키는 들어 있지 않아, 복원한 프로젝트를 다시 점검하면 비밀값 발견이 새것으로 보입니다.

**전부**를 백업하고 되돌리려면 **서비스를 멈춘 뒤** 폴더를 복사합니다.

```bash
.venv/bin/python -m prism stop
(umask 077 && tar czf ~/prism-backup.tar.gz -C ~/.local/share --exclude=prism/tools --exclude=prism/trivy-cache prism)
.venv/bin/python -m prism start
```

```bash
# 되돌리기: 지금 폴더를 지우지 않고 옆으로 옮긴 다음 푼다
.venv/bin/python -m prism stop
before=~/.local/share/prism.before-$(date +%Y%m%d-%H%M%S)
mv ~/.local/share/prism "$before"
tar xzf ~/prism-backup.tar.gz -C ~/.local/share
mv "$before"/{tools,trivy-cache} ~/.local/share/prism/
.venv/bin/python -m prism start
```

백업에는 근거 원본과 지문 키가 들어 있으므로 다른 사람에게 보내지 마세요. 공유하려면 화면의 **보고서**를 내려받습니다.

## 개발

```bash
.venv/bin/pip install --require-hashes -r requirements-dev.lock
.venv/bin/playwright install chromium-headless-shell   # 브라우저 시험용
.venv/bin/python -m pytest tests                       # 점검기가 설치되어 있어야 모두 실행됨
.venv/bin/python -m bench.speed --out /tmp/speed --src 지금=.   # 성능. 다른 버전의 폴더를 --src로 더하면 번갈아 잽니다
.venv/bin/python -m bench.score --out /tmp/score --seeds 20 --src 지금=.   # 정답지로 채점
.venv/bin/python -m bench.fixed --out /tmp/fixed --pairs 40 --src 지금=.   # "고쳐짐" 채점
.venv/bin/python -m bench.skills                       # AI 스킬 검사 채점
```

- 바뀐 점 [CHANGELOG.md](CHANGELOG.md), 확인하지 못한 것과 한계 [docs/TO_VERIFY.md](docs/TO_VERIFY.md)
- 진행 상황 [STATUS.md](STATUS.md), 결정과 이유 [docs/DECISIONS.md](docs/DECISIONS.md), 자료 형식 [docs/CONTRACT.md](docs/CONTRACT.md)
- 지켜야 할 규칙과 깨 보는 법 [docs/RULES.md](docs/RULES.md)
- 진짜 제품에 써 본 기록 [docs/FIELD_TEST.md](docs/FIELD_TEST.md)
- 시험 결과와 한계 [docs/VERIFICATION.md](docs/VERIFICATION.md), 보안 경계 [SECURITY.md](SECURITY.md), 의존성 라이선스 [docs/LICENSES.md](docs/LICENSES.md)
- 발행 기록 [memory/LOG.md](memory/LOG.md). 새로 받은 폴더에서는 `git -c alias.gate='!sh memory/gate.sh' gate start`를 한 번 실행합니다. 시험과 보안 점검의 기록이 없으면 버전 태그가 올라가지 않습니다.

## 라이선스

우리가 쓴 코드와 글은 [Apache-2.0](LICENSE)입니다. 아래는 들어 있지 않습니다.

- **HackNyang과 Prism의 이름, 냥이 그림**: [BRAND.md](BRAND.md)
- **함께 넣은 다른 사람의 것**: 공통 디자인, 지식센터의 공식 자료, 해설 카드 23개에 짧게 옮긴 수정 코드. 각자의 조건을 따릅니다. [NOTICE](NOTICE), [docs/LICENSES.md](docs/LICENSES.md), [prism/knowledge/SOURCES.md](prism/knowledge/SOURCES.md)

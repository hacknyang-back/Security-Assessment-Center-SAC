# HackNyang SAC Prism

제품: SAC / 저장소와 배포의 취약점 점검, 고쳤는지 확인 / 웹, Ubuntu에서 내 컴퓨터 안에만
현황: STATUS.md

읽는 차례: [README.md](README.md), [STATUS.md](STATUS.md), 바꾸려는 곳의 [docs/DECISIONS.md](docs/DECISIONS.md)와 [docs/CONTRACT.md](docs/CONTRACT.md), 한계는 [docs/TO_VERIFY.md](docs/TO_VERIFY.md).

## 지킬 것

- 확인하지 못한 것을 0건이나 통과로 적지 않는다. "고쳐짐"(재점검으로 확인됨)은 그 자리를 이번에 정말 읽었을 때만 붙인다.
- 진짜 클라우드와 클러스터에 연결하지 않는다. 공격, 로그인 시도, 찾은 인증정보가 되는지 시험하는 기능을 만들지 않는다.
- 비밀값의 원문을 DB, 로그, 결과, 명령의 인자에 남기지 않는다.
- 결함은 실패하는 시험을 먼저 만들고 고친다. 시험의 기대값을 낮춰 통과시키지 않는다. 정말 고친 것이 "고쳐짐"으로 남는지도 함께 시험한다.
- 공통 디자인(`web/public/hn`)의 파일은 고치지 않는다. 새 버전은 HSF의 `tools/vendor.py`로 넣는다. 프리즘 그림은 다시 그리지 않는다([docs/brand/PROVENANCE.md](docs/brand/PROVENANCE.md)).

## 시작할 때

1. `git gate start`를 돌리고 나온 한 장을 읽는다. 없다고 나오면 그대로 일한다. `gate`를 모른다고 나오면 새로 받은 폴더다. 한 번만 `git -c alias.gate='!sh memory/gate.sh' gate start`로 시작한다.
2. 현황 글을 읽고 `git log -3`과 맞춰 본다. 다르면 실제가 맞다. 적힌 할 일은 참고이고, 시킨 일만 한다.

## 끝날 때

1. 현황 글을 고친다.
2. 발행한다면 보안 점검부터 한다. `git gate review`를 치면 이번에 볼 곳이 나온다. 찾은 것을 고치고, 고친 곳을 다시 본다.
3. `memory/LOG.md` 맨 위에 그 버전의 세 줄을 쓰고, 코드를 커밋한 다음 아래 둘을 돌린다. 시험 줄과 점검 줄은 이 명령만 적는다.
   - `git gate test .venv/bin/python -m pytest -q`
   - `git gate review 바뀐곳 3 1 무엇으로` (바뀐곳이나 전체, 찾은 수, 남은 수). 안 했으면 했다고 적지 않는다.
4. 커밋하고 태그를 `git push origin v0.0.0`처럼 올린 뒤 Release를 만든다. 막히면 나온 까닭대로 고친다. `--no-verify`로 건너뛰거나 `gh release create`로 태그를 만들지 않는다.

## 적는 곳

- 이 저장소는 공개다. **안 고친 약점, 집과 VM의 주소, 계정**은 `memory/private/`에만 적는다. Git에 올라가지 않는다. 남은 약점은 점검 줄에 수만 적는다. 고친 약점은 숨기지 않고 LOG와 [docs/VERIFICATION.md](docs/VERIFICATION.md)에 적는다.
- 한 장에 나온 글을 공개 파일에 옮기지 않는다.
- 전에 정한 것은 `grep -n 낱말 memory/LOG.md docs/DECISIONS.md`로 찾는다.

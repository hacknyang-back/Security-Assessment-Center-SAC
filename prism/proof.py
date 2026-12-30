"""회귀 시험의 전후 결과가 무엇을 말해 주는가. Prism은 시험을 돌리지 않는다. CI나 사람이 돌린 결과를 근거 파일(prism.evidence/1, kind regression)로 받아,
같은 시험이 같은 도우미로 고치기 전에는 기대한 조건에서 실패하고 고친 뒤에는 통과했을 때만 '시험으로 확인됨'이라고 한다. 파일이 스스로 적은 결론은 받지 않는다.
파일의 글로만 가르므로, 파일이 진짜인지와 시험이 문제를 제대로 겨누는지는 알 수 없다."""
import re

from .mask import mask

SIDE = {"commit", "digest", "outcome", "file_digest", "support_digest", "env", "message"}  # digest: 시험 본문의 SHA-256, file_digest: 시험 파일 전체의 SHA-256, support_digest: 시험 폴더와 conftest와 pytest 설정의 SHA-256
FIELDS = {"tool", "rule", "file", "finding", "test", "before", "after"}
OUTCOME = {"passed": "통과", "failed": "실패", "error": "준비하다 오류", "skipped": "건너뜀", "timeout": "시간 초과"}
LABEL = {"none": "시험 근거 없음", "open": "고친 뒤에도 실패", "proven": "시험으로 확인됨", "unsure": "사람이 봐야 함", "absent": "앞 버전에 그 기능이 없음", "not_run": "시험이 끝까지 돌지 않음",
         "same": "앞 버전에서도 통과", "mismatch": "견줄 수 없는 결과"}
RANK = list(LABEL)[1:]  # 시험이 여럿이면 앞의 것이 이긴다. 하나라도 고친 뒤에 실패하면 고쳐진 것이 아니다
LATE = re.compile(r"\bTimeout\b|\btimed? ?out\b|TimeoutExpired", re.I)
ABSENT = re.compile(r"^(?:\w+\.)*(?:AttributeError: .*has no attribute|ImportError|ModuleNotFoundError|NameError|TypeError: .*(?:unexpected keyword argument|positional argument|required keyword-only)|TypeError(?: \[\w+\])?: \S+ is not a function)", re.S)
SCREEN = re.compile(r"Locator expected|element\(s\) not found|waiting for (?:locator|selector)|\bassert (?:404|405|501) ==|\bhasattr\(")  # 기대가 틀린 것인지 그 화면이나 주소가 아직 없던 것인지 글로는 모른다
# shortcut: pytest의 실패 글만 안다. 다른 도구의 실패는 '사람이 봐야 함'이 된다. 그 도구의 진짜 결과로 재 본 다음 넓힌다
EXPECTED = re.compile(r"^(?:AssertionError\b|assert |Failed: DID NOT RAISE)")


def tidy(rec):
    """받은 기록을 저장할 모양으로. 실패 글에는 비밀값이 섞이므로 가리고, 모르는 칸은 받지 않는다. 틀리면 그 까닭."""
    for k in ("tool", "rule", "test"):
        if not (isinstance(rec.get(k), str) and rec[k].strip() and len(rec[k]) <= 300):
            return f"회귀 시험 기록은 {k}(300자 이내)가 필요"
    for k in ("file", "finding"):
        if rec.get(k) is not None and not (isinstance(rec[k], str) and len(rec[k]) <= 400):
            return f"{k}은(는) 400자 이내 글자여야 함"
    for k, name in (("before", "고치기 전"), ("after", "고친 뒤")):
        x = rec.get(k)
        if not isinstance(x, dict) or not all(isinstance(v, str) for v in x.values()):
            return f"{k}({name})는 글자 칸을 담은 객체여야 함(JSON 파일로만 넣을 수 있음)"
        if odd := set(x) - SIDE:
            return f"{k}에 쓰지 않는 칸: {', '.join(sorted(odd))[:120]}. 비밀값 원문일 수 있어 저장하지 않습니다"
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", x.get("commit", "")):
            return f"{k}.commit은 줄이지 않은 커밋 40자리여야 함"
        if not re.fullmatch(r"[0-9a-f]{64}", x.get("digest", "")) or not re.fullmatch(r"(?:[0-9a-f]{64})?", x.get("file_digest", "")):
            return f"{k}.digest는 시험 본문의 SHA-256 64자리여야 함"
        if not re.fullmatch(r"(?:[0-9a-f]{64})?", x.get("support_digest", "")):
            return f"{k}.support_digest는 시험 폴더와 conftest의 SHA-256 64자리여야 함"
        if x.get("outcome") not in OUTCOME:
            return f"{k}.outcome은 {', '.join(OUTCOME)} 중 하나"
        rec[k] = {n: mask(v)[:2000] if n in ("message", "env") else v for n, v in x.items() if v}
    rec["test"] = mask(rec["test"], True)
    return None


def sort(rec, grade="tool"):
    """기록 하나를 가른다. 반환: (종류, 까닭)."""
    b, a = rec["before"], rec["after"]
    said, env = b.get("message", "").strip(), (b.get("env"), a.get("env"))
    if a["commit"] == b["commit"]:
        return "mismatch", "앞뒤가 같은 버전임"
    if a["digest"] != b["digest"]:
        return "mismatch", "앞뒤 시험의 내용이 다름"
    if a["outcome"] == "failed":
        return "open", "고쳤다는 버전에서도 이 시험이 실패함"
    for x, name in ((b, "고치기 전"), (a, "고친 뒤")):
        if x["outcome"] not in ("passed", "failed"):
            return "not_run", f"{name}의 결과가 '{OUTCOME[x['outcome']]}'임"
    if b["outcome"] == "passed":
        return "same", "고치기 전에도 통과함: 이 시험은 그 문제를 알아보지 못함"
    if said.startswith("failed on setup"):
        return "not_run", "고치기 전에 시험을 준비하다 실패함"
    if ABSENT.match(said):
        return "absent", "고치기 전 버전에 함수나 인자가 없어 실패함: 문제가 있었다는 증거가 아님"
    if LATE.search(said) and not EXPECTED.match(said):
        return "not_run", "고치기 전의 실패가 시간 초과임"
    if not said:
        return "unsure", "고치기 전에 왜 실패했는지 적혀 있지 않음"
    if SCREEN.search(said) or not EXPECTED.match(said):
        return "unsure", "고치기 전의 실패가 기대한 조건 때문인지 글만으로 알 수 없음"
    whole = b.get("file_digest"), a.get("file_digest")
    if all(whole) and whole[0] != whole[1]:
        return "unsure", "시험의 본문은 같지만 시험 파일의 다른 부분이 앞뒤로 다름: 고쳐서가 아니라 시험이 느슨해져서 통과했을 수 있음"
    if not (b.get("support_digest") and a.get("support_digest")):  # v0.7.1까지의 기록에는 이 칸이 없다
        return "unsure", "시험이 부르는 도우미와 conftest가 앞뒤로 같았는지 적혀 있지 않음. v0.7.1의 도구로 만든 근거면 새 도구로 다시 만들어 넣으세요. 시험이 제품과 같은 맨 위 폴더에 있으면 가를 수 없습니다"
    if b["support_digest"] != a["support_digest"]:
        return "unsure", "시험의 본문은 같지만 도우미나 conftest가 든 시험 폴더나 pytest 설정이 앞뒤로 다름: 고쳐서가 아니라 시험이 느슨해져서 통과했을 수 있음"
    if all(env) and env[0] != env[1]:
        return "unsure", "앞뒤를 돌린 환경이 다름"
    if grade == "statement":
        return "unsure", "시험 도구의 결과가 아니라 사람이 적은 진술임"
    return "proven", "같은 시험이 고치기 전에는 기대한 조건에서 실패하고 고친 뒤에는 통과함. 시험 폴더와 그 위의 conftest, 맨 위 폴더의 pytest 설정도 앞뒤가 같음"


def view(records, seen=None):
    """발견 하나에 이어진 기록들을 한 줄로. records: [{…기록, at, grade, source}], seen: 그 도구의 마지막 결과가 본 커밋."""
    if not records:
        return {"key": "none", "label": LABEL["none"], "why": "", "current": False}
    tests = {}
    for r in sorted(records, key=lambda r: r["at"]):  # 같은 시험은 나중에 돌린 것이 앞의 것을 대신한다
        tests.setdefault(r["test"], []).append(r)
    got = []
    bare = lambda r: [{k: v for k, v in r[s].items() if k != "support_digest"} for s in ("before", "after")]  # noqa: E731
    for rs in tests.values():
        last = [r for r in rs if r["at"] == rs[-1]["at"]]
        whole = [bare(r) for r in last if r["after"].get("support_digest")]  # 같은 결과에서 도우미의 지문까지 적어 다시 만든 것이 있으면, 적지 않은 것은 그것으로 대신한다
        last = [(sort(r, r["grade"]), r) for r in last if r["after"].get("support_digest") or bare(r) not in whole]
        got.append(last[0] if len({k for (k, _), _ in last}) == 1 else (("unsure", "같은 시각에 돌린 같은 시험의 결과가 서로 다름"), last[0][1]))
    (key, why), r = min(got, key=lambda x: (RANK.index(x[0][0]), x[1]["test"]))
    b, a = r["before"], r["after"]
    current = key == "proven" and seen == a["commit"]
    notes = []
    if key == "proven" and not current:
        notes.append("마지막으로 넣은 도구 결과가 본 버전에서 이 시험을 돌린 기록은 없음")
    if not (b.get("env") and a.get("env")):
        notes.append("앞뒤를 돌린 실행 환경이 적혀 있지 않음")
    return {"key": key, "label": LABEL[key] + (" (다른 버전)" if key == "proven" and not current else ""), "why": why, "current": current, "notes": notes, "test": r["test"], "tests": len(tests),
            "before": b["commit"], "after": a["commit"], "said": b.get("message", "")[:300], "at": r["at"], "source": r["source"]}

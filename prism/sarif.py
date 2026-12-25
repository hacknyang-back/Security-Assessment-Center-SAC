"""SARIF 2.1.0 읽기: 다른 점검 도구의 결과 파일에서 정해진 칸만 뽑는다. 파일은 신뢰하지 않는다.
서버 밖의 프로세스로 실행한다(outside.py). 아주 크거나 이상한 파일이 서버의 메모리와 시간을 쓰지 못하게 한다.
코드 조각(snippet), 마크다운, 링크, 실행한 명령과 환경(invocations의 나머지 칸)은 비밀값이 들어 있을 수 있어 뽑지 않는다.
도구가 남긴 알림이 가리킨 파일(spots)과 원래 파일 위치(uri)는 앞 결과와 견주는 데만 쓰고 저장하지 않는다(outside.py)."""
import hashlib
import json
import re
import resource
import runpy
import sys
from pathlib import Path
from urllib.parse import unquote

mask, mask_path = (runpy.run_path(str(Path(__file__).with_name("mask.py")))[k] for k in ("mask", "mask_path"))  # -I로 따로 실행하므로 패키지로는 불러올 수 없다

MAX_RUNS, MAX_RESULTS, MAX_NOTES, MAX_SPOTS = 20, 10_000, 100_000, 20_000
SURE = re.compile(r"(LOW|MEDIUM|HIGH) CONFIDENCE")  # Semgrep은 확신 정도를 규칙의 tags에 적는다
LEVEL = {"error": "HIGH", "warning": "MEDIUM", "note": "LOW", "none": None}
AI_TOOLS = ("security-audit-",)  # Cloudflare security-audit 스킬: security-audit-unit-review, security-audit-diff-review
SKIPPED = re.compile(r"(?i)skip|ignor|exclud|exceed|too (?:large|big|long|many)|time[ds]?[ -]?out|not (?:be )?(?:read|pars|analy[sz]|scann|support)|cannot|could ?n.t|can't|unable|fail|truncat|건너|못")
BLANK = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0100-\U000e01ef]")  # 글자로 분류되지만 화면에 아무것도 보이지 않는 것


class Bad(ValueError):
    """사용자에게 그대로 보여 줄 이유."""


def visible(v):
    """사람 눈에 보이는 글자만 남긴다. 목록에 적은 문자만 지우면 새로 나온 숨은 문자가 빠져나가므로, 유니코드 분류로 거른다."""
    return BLANK.sub("", v if v.isprintable() else "".join(c if c.isprintable() or c in "\n\t" else " " if c.isspace() and c > "\x7f" else "" for c in v))


def text(v, limit, name=True):
    """가린 뒤에 자른다. 먼저 자르면 잘린 비밀값이 비밀값의 모양을 잃어 가려지지 않는다."""
    return mask(visible(v), name)[:limit].strip() if isinstance(v, str) else ""


def d(v):
    return v if isinstance(v, dict) else {}


def ls(v):
    return v if isinstance(v, list) else []


def severity(result, rule):
    """(정규화한 심각도, 원문). security-severity(0~10 점수)가 있으면 그것을, 없으면 level을 쓴다."""
    props = d(result.get("properties"))
    level = result.get("level") or d(rule.get("defaultConfiguration")).get("level") or "warning"
    raw = text(props.get("severity"), 20) or text(level, 20)
    for p in (props, d(rule.get("properties"))):
        try:
            n = float(p["security-severity"])
        except (KeyError, TypeError, ValueError):
            continue
        if 0 <= n <= 10:
            return "CRITICAL" if n >= 9 else "HIGH" if n >= 7 else "MEDIUM" if n >= 4 else "LOW" if n > 0 else None, raw
    return LEVEL.get(level if isinstance(level, str) else ""), raw


def message(result, rule):
    m = d(result.get("message"))
    out = m.get("text")
    if not isinstance(out, str):  # 규칙에 적어 둔 문장을 이름으로 가리키는 형식
        out = d(d(rule.get("messageStrings")).get(m.get("id") if isinstance(m.get("id"), str) else "")).get("text")
    args = [text(str(a)[:20_000], 200, False) for a in ls(m.get("arguments"))[:100]] if isinstance(out, str) and "{" in out else []  # 한 번씩만 가린다. 같은 인자를 만 번 쓰는 작은 파일이 있다
    out = re.sub(r"\{(\d{1,2})\}", lambda x: args[int(x[1])] if int(x[1]) < len(args) else x[0], text(out, 4000, False)) if isinstance(out, str) else ""
    return text(out, 2000, False)


def find(result, sets):
    """이 결과의 규칙. CodeQL처럼 규칙을 tool.extensions에 두는 도구가 있다. 번호가 가리킨 규칙의 이름이 결과의 것과 다르면 이름으로 찾는다."""
    ref = d(result.get("rule"))
    index, rid, comp = result.get("ruleIndex", ref.get("index")), result.get("ruleId") or ref.get("id"), d(ref.get("toolComponent")).get("index")
    rules = sets[comp + 1] if type(comp) is int and 0 <= comp < len(sets) - 1 else sets[0]
    same = lambda r: not rid or not r.get("id") or r["id"] == rid or isinstance(rid, str) and rid.startswith(f"{r['id']}/")  # noqa: E731
    if type(index) is int and 0 <= index < len(rules) and same(rules[index]):
        return rules[index]
    return next((r for x in (rules, *sets) for r in x if rid and r.get("id") == rid), {})


def identity(rule, at, fp):
    """묶는 데 쓸 값. 가리거나 자른 뒤에는 다른 규칙과 파일이 같아 보일 수 있어 원문으로 만든다. at은 %20과 file://을 푼 위치다(plain). 0.4.0은 풀지 않은 것으로 만들었다."""
    return hashlib.sha256(json.dumps([rule, at, fp]).encode()).hexdigest()


def one(result, sets):
    if not isinstance(result, dict):
        raise Bad("결과의 형식이 SARIF 2.1.0과 다릅니다")
    ref = d(result.get("rule"))
    rule = find(result, sets)
    rid = text(result.get("ruleId") or ref.get("id") or rule.get("id"), 120) or "규칙 이름 없음"
    where = d(d(next(iter(ls(result.get("locations"))), None)).get("physicalLocation"))
    uri, line = d(where.get("artifactLocation")).get("uri"), d(where.get("region")).get("startLine")
    sev, raw = severity(result, rule)
    msg = message(result, rule)
    fps = {**d(result.get("fingerprints")), **d(result.get("partialFingerprints"))}
    fp = sorted(f"{k}={v}" for k, v in fps.items() if isinstance(v, str) and v != "requires login")  # Semgrep은 로그인하지 않으면 지문 자리에 이 글을 적는다
    short, own = d(rule.get("shortDescription")).get("text"), result.get("ruleId") or ref.get("id") or rid
    # Semgrep의 짧은 설명은 'Semgrep Finding: 규칙 이름'뿐이라 무엇이 문제인지 알 수 없다. 이때는 설명의 첫 문장을 쓴다
    title = "" if isinstance(short, str) and isinstance(own, str) and own in short else text(short, 200, False)
    sure = next((m[1] for t in ls(d(rule.get("properties")).get("tags")) if isinstance(t, str) and (m := SURE.fullmatch(t))), "")
    if isinstance(uri, str) and len(uri) > 4000:
        uri = "sha256:" + hashlib.sha256(uri.encode("utf-8", "surrogatepass")).hexdigest()
    at = plain(uri)
    return {"rule": rid, "severity": sev, "severity_raw": raw, "message": msg, "title": title if title and title != rid else re.split(r"(?<=[.!?。])\s", msg)[0][:200] or rid,
            "file": mask_path(at)[:300], "line": line if type(line) is int and 0 < line < 10**8 else None,
            "confidence": text(d(result.get("properties")).get("confidence"), 20) or sure, "same": identity(own, at or uri, fp), "fp": bool(fp), "raw": [own, uri, fp], "at": at}


def plain(uri):
    """파일 위치의 글자. file:// 와 %20 같은 표기를 풀고, 윈도의 위치(src\\a.py, C:\\work\\a.py)는 /로 적는다."""
    p = re.sub(r"^file://[^/]*|^file:", "", visible(unquote(uri)).strip(), flags=re.I) if isinstance(uri, str) else ""
    p = p.replace("\\", "/") if "\\" in p and ("/" not in p or re.match(r"[A-Za-z]:|\\\\", p)) else p
    return "/" + p if re.match(r"[A-Za-z]:/", p) else p


def base(r):
    """도구가 적은 저장소의 위치. 파일 위치가 절대 경로일 때 저장소 안의 위치를 알아내는 데만 쓴다."""
    places = [d(v).get("uri") for k, v in d(r.get("originalUriBaseIds")).items()] + [d(d(i).get("workingDirectory")).get("uri") for i in ls(r.get("invocations"))]
    return next((p.rstrip("/") for u in places if (p := plain(u)).startswith("/") and p.rstrip("/")), "")


def notices(r):
    """도구가 적은 알림의 (정도, 가리킨 파일들). 파일의 일부를 읽지 못했거나 시간이 넘었다는 말이 여기에만 있을 때가 많다. 글에서는 파일 이름처럼 보이는 낱말을 모두 뽑는다."""
    for i in ls(r.get("invocations")):
        for n in [d(x) for k in ("toolExecutionNotifications", "toolConfigurationNotifications") for x in ls(d(i).get(k))]:
            where = [d(d(d(x).get("physicalLocation")).get("artifactLocation")).get("uri") for x in ls(n.get("locations"))[:50]]
            says = d(n.get("message")).get("text")
            words = re.findall(r"[^\s\"'`,;()<>\[\]]+", says[:4000]) if isinstance(says, str) else []
            quoted = re.findall(r"[\"'`]([^\"'`\n]{1,300})[\"'`]", says[:4000]) if isinstance(says, str) else []  # 빈칸이 든 파일 이름
            level = n.get("level", "warning")
            if level not in ("warning", "error") and not (isinstance(says, str) and SKIPPED.search(says[:4000])):
                words, quoted = [], []  # 그냥 알리는 말이다. 건너뛰었다는 말이면 정도가 note라도 읽지 못한 것이다
            yield level, {re.sub(r"[.:]+$|(?::\d+)+:?$", "", x) for x in (*words, *quoted) if "." in x or "/" in x} | {p for u in where if (p := plain(u)[:1000])}


def run(r):
    if not isinstance(r, dict):
        raise Bad("runs의 형식이 SARIF 2.1.0과 다릅니다")
    tool = d(r.get("tool"))
    driver = d(tool.get("driver"))
    name = text(driver.get("name"), 120)
    if not name:
        raise Bad("도구 이름(tool.driver.name)이 없습니다. SARIF 2.1.0 결과 파일인지 확인하세요")
    if r.get("results") is not None and not isinstance(r["results"], list):
        raise Bad("results가 목록이 아닙니다")
    sets = [[d(x) for x in ls(d(part).get("rules"))] for part in (driver, *ls(tool.get("extensions")))]
    # 같은 도구가 언어나 폴더마다 따로 만든 결과를 구분하는 이름. 마지막 / 뒤는 실행마다 바뀐다(SARIF 3.17.3)
    kind = text(d(r.get("automationDetails")).get("id"), 120).rpartition("/")[0].strip("/")
    notes = list(notices(r))
    unread = [t for level, t in notes if level in ("warning", "error")]
    spots = sorted({x for _, t in notes for x in t})
    skipped, out, hidden = {"suppressed": 0, "absent": 0, "not_a_problem": 0, **({"unread": len(unread)} if unread else {})}, [], []
    for x in ls(r.get("results")):
        x_ = d(x)
        # 숨김 처리는 심사 중이거나 거절되면 유효하지 않다(SARIF 3.27.23)
        if ls(x_.get("suppressions")) and not any(d(s).get("status") in ("underReview", "rejected") for s in x_["suppressions"]):
            skipped["suppressed"] += 1
            hidden.append(one(x, sets))
        elif x_.get("baselineState") == "absent":
            skipped["absent"] += 1
        elif x_.get("kind", "fail") not in ("fail", "open", "review"):
            skipped["not_a_problem"] += 1
        else:
            out.append(one(x, sets))
    # 돌린 규칙을 모두 적는 도구(lists)라면, 거기에 없는 규칙은 이번에 돌리지 않은 것이다. 나온 규칙만 적는 도구에서는 알 수 없다
    listed = {text(x.get("id"), 120) for part in sets for x in part}
    fired = {text(d(x).get("ruleId") or d(d(x).get("rule")).get("id"), 120) for x in ls(r.get("results"))} | {x["rule"] for x in (*out, *hidden)}
    rules = sorted(listed)[:20_000]
    commit = next((c for v in ls(r.get("versionControlProvenance")) if isinstance(c := d(v).get("revisionId"), str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", c)), None)
    return {"tool": f"{name} ({kind})"[:120] if kind else name, "version": text(driver.get("semanticVersion") or driver.get("version"), 60), "ai": name.startswith(AI_TOOLS), "commit": commit,
            "complete": r.get("results") is not None and not any(d(i).get("executionSuccessful") is False for i in ls(r.get("invocations"))) and not any(level == "error" for level, _ in notes) and len(spots) <= MAX_SPOTS and len(notes) <= MAX_NOTES,  # 알림이 너무 많으면 무엇을 못 보았는지 다 적지 못한다
            "skipped": skipped, "results": out, "hidden": hidden, "rules": rules, "lists": bool(listed - fired), "spots": spots[:MAX_SPOTS], "base": base(r)}


def read(raw):
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (ValueError, RecursionError, MemoryError) as e:
        raise Bad("JSON 형식이 아니거나 너무 복잡합니다") from e
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0" or not isinstance(doc.get("runs"), list):
        raise Bad("SARIF 2.1.0 파일이 아닙니다")
    if not 0 < len(doc["runs"]) <= MAX_RUNS:
        raise Bad(f"한 파일의 실행(runs)은 1개에서 {MAX_RUNS}개까지 받습니다")
    if (n := sum(len(ls(d(r).get("results"))) for r in doc["runs"])) > MAX_RESULTS:
        raise Bad(f"결과가 {n:,}건입니다. {MAX_RESULTS:,}건까지 받습니다. 도구에서 범위를 나누어 만드세요")
    return [run(r) for r in doc["runs"]]


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (65, 65))  # 서버가 먼저 꺼져도 혼자 계속 돌지 않는다
    try:
        result = {"runs": read(sys.stdin.buffer.read())}
    except Bad as e:
        result = {"error": str(e)}
    except (MemoryError, RecursionError):
        result = {"error": "파일이 너무 크거나 복잡해서 읽지 못했습니다"}
    json.dump(result, sys.stdout)

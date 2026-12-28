"""점검 결과를 사람이 쓰는 형태로: 먼저 할 일 다섯 개(고정 순서), 한국어 설명, 확인하지 못한 영역, 전후 비교.
종합 점수는 만들지 않는다. 직접 측정한 결과와 가져온 결과를 섞어 세지 않는다."""
import re
from collections import Counter, defaultdict
from pathlib import PurePosixPath

from . import deps, places

AREAS = {  # 화면·보고서·그래프가 같은 이름을 쓴다
    "source": "현재 소스", "uncommitted": "커밋하지 않은 파일", "history": "Git 이력", "image": "이미지 층",
    "image_vuln": "이미지 패키지", "deps": "의존성", "config": "Dockerfile·Terraform 설정", "code": "Python 코드",
    "rules": "Compose·보안 그룹(Prism 규칙)", "skills": "AI 스킬·지시 파일", "prepare": "입력 준비",
}
STATUS = {"ok": "확인함", "partial": "일부 확인", "stale": "확인 못 함(DB 오래됨)", "not_checked": "확인 못 함",
          "failed": "확인 못 함(실행 실패)", "timeout": "확인 못 함(시간 초과)", "aborted": "확인 못 함(중단)",
          "not_applicable": "해당 없음"}
TARGET = {"declaration": "선언", "artifact": "산출물", "runtime": "운영", "statement": "진술", "ai": "AI 의견"}
GRADE = {"measured": "측정", "tool": "도구 결과", "statement": "진술"}
CHECK = {"C1": "목표 소스에서 제거", "C2": "기존 인증정보 폐기·교체", "C3": "과거 노출 범위 검토", "C4": "목표 이미지 확인",
         "C5": "필수 서버 배포 일치", "C6": "현재 배포의 재검증"}
CHECK_STATE = {"PASS": "충족", "FAIL": "미충족", "PARTIAL": "일부 충족", "NOT_TESTED": "미검증", "NOT_APPLICABLE": "적용 제외"}
KIND = {"source_scan": "소스 점검", "history_scan": "이력 점검", "image_scan": "이미지 점검", "deploy": "배포", "verify": "재검증", "rotation": "교체",
        "exposure": "노출 범위", "regression": "회귀 시험", "dismiss": "오탐 처리", "dismiss_review": "오탐 별도 검토", "record": "수업용 진술"}
CLASS = {1: "노출된 비밀값", 2: "인터넷에 열린 DB·관리 기능", 3: "매우 높은 문제나 수정 버전이 있는 심각한 취약점", 4: "나머지"}
STATED = {"rotated": "교체했다는 것은 사람이 적은 기록입니다. 옛 값이 정말 폐기됐는지는 확인하지 않았습니다."}  # 판정의 바탕(basis)이 진술일 때 화면과 보고서가 함께 적는 말
OPEN_TO_NET = {"compose-db-port-published", "compose-admin-port-published", "sg-db-open-to-world",
               "sg-admin-open-to-world", "sg-all-ports-open-to-world", "AWS-0180", "AWS-0107", "AWS-0104", "cloud-firewall-open", "k8s-service-open"}
KEYED = ("source", "uncommitted", "history", "image")  # 발견의 이름에 프로젝트 키로 만든 비밀값 지문이 든 영역
SEV = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
SEV_KO = {4: "매우 높음", 3: "높음", 2: "보통", 1: "낮음", 0: "적혀 있지 않음"}
NOT_FIXED = "'이 자리에는 해당 없음'이던 것이 사라짐. 고친 것으로 세지 않음"
CLOSED = {"false_positive", "accepted", "verified", "aside"}
STATE = {"open": "열림", "aside": "이 자리에는 해당 없음", "fp_review": "오탐 검토 대기", "false_positive": "오탐", "accepted": "위험 수용", "fixed": "조치함",
         "verified": "재점검으로 확인됨", "incomparable": "비교 불가"}

# 고정 언어별 지원 범위(4.1). 결과 화면에 항상 보인다.
SUPPORT = [
    ("Python", "확인", "requirements 파일과 잠금 파일에 버전이 정해진 것만", "확인(Bandit)"),
    ("JavaScript·TypeScript", "확인", "잠금 파일이 있으면 확인(개발용 패키지 포함)", "확인하지 않음"),
    ("그 밖의 언어", "확인", "Trivy가 지원하는 파일만", "확인하지 않음"),
    ("Dockerfile, Terraform, Kubernetes YAML", "확인", "해당 없음", "설정 확인(Trivy)"),
    ("Compose", "확인", "해당 없음", "Prism 규칙"),
    ("GitHub Actions, 셸 스크립트", "확인", "해당 없음", "확인하지 않음"),
    ("AI 스킬, 에이전트, 훅, MCP 설정, 지시 파일", "확인", "해당 없음", "Prism 규칙. 읽기만 하며 실행을 막지는 못함"),
]

EXPLAIN = {
    "secret": ("저장소나 이미지를 받은 사람은 지운 값도 예전 커밋과 아래층에서 볼 수 있습니다.",
               "핵심은 이력 삭제가 아니라 값의 교체입니다. 해당 값을 폐기·교체하고, 누가 언제부터 볼 수 있었는지 노출 범위를 기록하세요. 소스에서는 환경 변수 등으로 옮깁니다.",
               "교체 기록과 노출 범위를 남기고 같은 범위를 다시 점검하세요."),
    "compose-db-port-published": ("DB 포트가 서버의 모든 주소에 열려 인터넷에서 접속을 시도할 수 있습니다.",
                                  "ports를 지우고 앱과는 내부 네트워크로 연결하세요. 꼭 필요하면 127.0.0.1:3306:3306처럼 묶습니다.",
                                  "다시 점검하고, 배포한 서버에서 포트가 닫혔는지 따로 확인하세요(선언과 운영은 다른 사실)."),
    "compose-admin-port-published": ("SSH·Docker API 같은 관리 포트가 모든 주소에 열려 있습니다.", "관리 포트는 공개하지 말고 VPN·터널로만 쓰세요.", "다시 점검하세요."),
    "compose-privileged": ("privileged 컨테이너는 호스트를 거의 그대로 다룰 수 있어, 앱이 뚫리면 서버 전체가 넘어갑니다.",
                           "privileged: true를 지우고 꼭 필요한 권한만 cap_add로 주세요.", "다시 점검하세요."),
    "compose-default-password": ("누구나 짐작하는 비밀번호는 비밀번호가 없는 것과 비슷합니다.",
                                 "긴 임의 값으로 바꾸고 ${DB_PASSWORD}처럼 밖에서 넣으세요. 이미 배포했다면 실제 DB 비밀번호도 바꾸세요.", "다시 점검하세요."),
    "compose-docker-socket": ("Docker 소켓을 가진 컨테이너는 호스트의 관리자 권한을 얻을 수 있습니다.", "소켓 연결을 지우세요.", "다시 점검하세요."),
    "compose-host-namespace": ("호스트 네트워크·프로세스를 공유하면 격리가 약해집니다.", "network_mode: host, pid: host를 지우세요.", "다시 점검하세요."),
    "compose-dangerous-capability": ("SYS_ADMIN 같은 권한은 컨테이너 탈출에 쓰입니다.", "필요한 최소 권한만 남기세요.", "다시 점검하세요."),
    "sg-db-open-to-world": ("보안 그룹이 DB 포트를 0.0.0.0/0, 즉 전 세계에 엽니다.",
                            "앱 서버의 보안 그룹만 허용하도록 바꾸세요(security_groups 참조).", "다시 점검하고 실제 클라우드 설정도 확인하세요."),
    "sg-admin-open-to-world": ("관리 포트가 전 세계에 열려 비밀번호 추측 공격을 받습니다.", "회사·집 주소만 허용하거나 Session Manager 등을 쓰세요.", "다시 점검하세요."),
    "sg-all-ports-open-to-world": ("모든 포트가 전 세계에 열려 있습니다.", "필요한 포트와 출발지만 허용하세요.", "다시 점검하세요."),
    "B608": ("문자열을 이어 붙여 만든 SQL은 입력값으로 쿼리를 바꿀 수 있습니다(SQL 인젝션).",
             "execute(\"... WHERE name LIKE ?\", (f\"%{q}%\",))처럼 매개변수로 넘기세요.", "고친 뒤 다시 점검하세요."),
    "B201": ("Flask 디버그 모드는 오류 화면에서 서버의 코드를 실행할 수 있게 합니다.", "운영에서는 debug=True를 지우고 환경 변수로만 켜세요.", "다시 점검하세요."),
    "B104": ("0.0.0.0에 묶으면 모든 네트워크에서 접속됩니다.", "컨테이너 밖에서 실행한다면 127.0.0.1로 묶으세요.", "다시 점검하세요."),
    "DS-0002": ("컨테이너가 root로 실행되면 앱이 뚫렸을 때 피해가 커집니다.", "Dockerfile에 USER로 일반 사용자를 지정하세요.", "다시 점검하세요."),
    "AWS-0180": ("RDS가 인터넷에서 직접 접속되도록 설정되어 있습니다.", "publicly_accessible = false로 바꾸세요.", "다시 점검하고 실제 RDS 설정도 확인하세요."),
    "AWS-0080": ("DB 저장소가 암호화되지 않습니다.", "storage_encrypted = true로 바꾸세요(기존 DB는 스냅샷 복원 필요).", "다시 점검하세요."),
    "vuln": ("알려진 취약점이 있는 버전입니다.", "수정된 버전으로 올리고 잠금 파일을 다시 만드세요.", "다시 점검하세요."),
    "config": ("설정이 권장 기준과 다릅니다.", "점검기 설명의 권장 값으로 바꾸세요.", "다시 점검하세요."),
    "code": ("위험할 수 있는 코드 작성법입니다.", "점검기 설명을 보고 안전한 방법으로 바꾸세요.", "다시 점검하세요."),
    "exposure": ("외부에 필요 이상으로 열려 있습니다.", "필요한 대상만 허용하세요.", "다시 점검하세요."),
    "ai-auto-run": ("AI 도구가 이 저장소를 열거나 도구를 켤 때, 사람이 치지 않아도 이 명령이 돕니다. 그 자체가 나쁜 것은 아닙니다.", "무엇을 하는 명령인지 읽고, 모르는 것이면 지우세요. Prism은 알릴 뿐 실행을 막지 못합니다.", "다시 점검하세요. 부르는 파일의 내용이 바뀌면 다시 묻습니다."),
    "ai-download-run": ("받는 쪽의 내용은 언제든 바뀔 수 있어, 오늘 괜찮던 줄이 내일 다른 일을 할 수 있습니다.", "파일로 받아 읽어 보고, 버전과 해시를 정해 확인한 다음 실행하세요.", "다시 점검하세요."),
    "ai-hidden-text": ("사람은 못 보고 AI는 읽는 글입니다. 사람이 검토해도 지나칩니다.", "보이지 않는 글자와 주석을 지우고, 인코딩한 글은 풀어서 적으세요.", "다시 점검하세요."),
    "ai-reads-secret": ("이 줄이 실행되면 열쇠나 토큰이 AI의 대화나 다른 파일로 옮겨질 수 있습니다.", "꼭 필요한 값 하나만 사람이 넘기게 바꾸세요. 이미 실행했다면 그 열쇠를 바꾸세요.", "다시 점검하세요."),
    "ai-sends-out": ("코드나 대화, 파일이 컴퓨터 밖으로 나갈 수 있습니다.", "무엇을 누구에게 보내는지 확인하고, 필요 없으면 지우세요.", "다시 점검하세요."),
    "ai-weakens-safety": ("묻고 실행하기, 격리 같은 보호를 끄면 다른 실수나 숨은 지시가 그대로 실행됩니다.", "이 줄을 지우고, 필요한 명령만 하나씩 허용하세요.", "다시 점검하세요."),
    "ai-not-described": ("설명만 읽은 사람은 이 일이 일어나는 것을 모릅니다.", "설명에 적거나, 필요 없는 줄이면 지우세요.", "다시 점검하세요."),
    "outside": ("다른 도구가 적었고 사람이 실제 문제라고 확인했습니다.", "'다른 도구의 결과' 화면에서 그 도구의 설명을 읽고 고치세요.", "그 도구로 다시 점검해 결과를 넣고, 고친 것을 사람이 확인하세요."),
    "secret-like": ("짐작하기 쉬운 값입니다.", "긴 임의 값으로 바꾸세요.", "다시 점검하세요."),
}


def explain(f):
    if f.get("explain"):  # 클라우드 자료의 규칙은 설명을 함께 갖고 있다(cloud.RULES)
        return f["explain"]
    why, fix, again = EXPLAIN.get(f["rule"]) or EXPLAIN.get(f["category"]) or EXPLAIN["config"]
    return {"why": why, "fix": fix, "recheck": again}


def klass(f):
    if f["category"] == "secret":
        return 1
    if f["rule"] in OPEN_TO_NET:
        return 2
    if f.get("severity") in ("CRITICAL", "HIGH") and (f["category"] == "vuln" and f.get("fixed") or f["category"] == "outside"):  # outside: 사람이 실제 문제로 확인한 것만 온다
        return 3
    if f.get("severity") == "CRITICAL" and not later(f):  # 고칠 버전이 없어도, 사람이 확인한 높음에 밀려 말없이 사라지지 않게
        return 3
    return 4


def aside(f):
    """그 자리에는 맞지 않음이 증명된 발견인가. 사람이 다시 연 것(status가 open)은 발견으로 센다."""
    return bool(f.get("aside")) and f.get("status") in (None, "aside")


def later(f):
    """같은 순서 안에서 뒤로 미루는가: 시험 코드의 발견과 개발할 때만 쓰는 패키지. 지우거나 닫지 않는다."""
    return bool(f.get("dev") or f.get("test") and f["category"] in ("code", "ai"))


def rank(f):
    """목록의 순서. 해당 없음은 맨 뒤, 시험 코드와 개발용은 같은 종류의 뒤."""
    return (aside(f), klass(f), later(f), -SEV.get(f.get("severity"), 0), f.get("rule") or "")


def tasks(findings, limit=5):
    """먼저 할 일. 고정 규칙: 노출된 비밀값 → 인터넷에 열린 DB·관리 기능 → 매우 높은 문제, 수정 버전이 있거나 사람이 확인한 심각한 문제 → 나머지.
    같은 순서에서는 심각도, 그다음 사람이 확인한 것이 먼저다. 확인하지 않은 경고의 수가 확인한 문제를 밀어내지 않는다."""
    groups = defaultdict(list)
    for f in sorted(findings, key=lambda f: f["key"]):  # 넣은 차례가 제목과 순서를 바꾸지 않게
        if f.get("status") in CLOSED or aside(f):
            continue
        k = klass(f)
        key = (k, "secrets") if k == 1 else (k, f.get("package") or f["rule"], later(f)) if k == 3 and f["category"] == "vuln" and f.get("fixed") else (k, f["category"] == "outside", bool(f.get("broke")), f["tool"], f["rule"], later(f))
        groups[key].append(f)
    out = []
    for key, fs in groups.items():
        k, f0 = key[0], fs[0]
        sure, broke = f0["category"] == "outside", f0.get("broke")  # broke: 고쳤다고 적었지만 회귀 시험이 고친 버전에서 실패함
        sev = max(SEV.get(f.get("severity"), 0) for f in fs)
        if k == 1:
            known = {f["secret"] for f in fs if f.get("secret")}
            masked = [f for f in fs if not f.get("secret")]
            where = sorted({AREAS[f["area"]] for f in fs})
            title = f"노출된 비밀값 {len(known)}개의 값 교체" + (f" (원문이 가려진 다른 도구 결과 {len(masked)}건 포함)" if masked else "")
            if all(f.get("test") for f in fs):
                title += ". 모두 시험 코드에 있음: 지어낸 값이면 오탐으로 처리하세요"
        elif k == 3 and f0["category"] == "vuln" and f0.get("fixed"):
            fixed = sorted({f["fixed"] for f in fs})
            title = f"{f0['package']} {f0['installed']} → {fixed[-1]} 이상으로 올리기 (취약점 {len(fs)}건)"
            where = sorted({f["file"] for f in fs if f.get("file")})
        else:
            title = f"{f0.get('title') or f0['rule']} ({f0['rule']}, {len(fs)}곳)" + (f", {f0['tool']}의 결과" + (". 고쳤다고 적었지만 시험이 실패함" if broke else "를 사람이 확인함") if sure else "")
            where = sorted({f"{f['file']}" + (f":{f['line']}" if f.get("line") else "") for f in fs if f.get("file")})
        if late := later(f0):
            title += ", 개발할 때만 쓰는 패키지" if f0.get("dev") else ", 시험 코드"
        reason = f"고정 순서 {k}: {'고쳐지지 않은 심각한 문제' if broke and k == 3 else '사람이 확인한 심각한 문제' if sure and k == 3 else CLASS[k]}" + (f". 심각도 {SEV_KO[sev]}" if k > 1 else "") + (
            ". 회귀 시험이 고친 버전에서 실패해 심각도가 같은 미확인 경고보다 앞에 둠" if broke else ". 사람이 실제 문제로 확인해 심각도가 같은 미확인 경고보다 앞에 둠" if sure else f". {'개발할 때만 쓰는 패키지' if f0.get('dev') else '시험 코드'}라 같은 순서의 뒤에 둠" if late else "")
        out.append({"class": k, "reason": reason, "confirmed": sure and not broke, "broke": bool(broke), "title": title, "later": late, "count": len(fs), "where": where[:6],
                    "severity": sev, "explain": explain(f0), "keys": [f["key"] for f in fs]})
    out.sort(key=lambda t: (t["class"], t["later"], -t["severity"], not (t["confirmed"] or t["broke"]), -t["count"], t["title"]))
    return out[:limit]


def unchecked(report):
    """확인하지 못한 것. 점검기가 조용하다는 이유로 안전하다고 표시하지 않는다."""
    items = []
    for area, a in report["areas"].items():
        if a["status"] not in ("ok", "not_applicable"):
            items.append({"area": AREAS.get(area, area), "status": STATUS.get(a["status"], a["status"]), "reason": a.get("reason")})
    for g in report["areas"].get("deps", {}).get("gaps") or []:
        items.append({"area": "의존성", "status": "확인 못 함", "where": g["file"],
                      "reason": g["why"] + (": " + ", ".join(g["names"][:8]) + (f" 외 {len(g['names']) - 8}개" if len(g["names"]) > 8 else "") if g.get("names") else "")})
    if loose := report["input"].get("uncommitted"):  # 커밋과 다른 파일은 비밀값만 본다. 코드에서 찾은 것이 없다는 말은 커밋한 것에만 맞다
        items.append({"area": "커밋하지 않은 파일", "status": "비밀값만 확인", "where": ", ".join(loose[:5]) + (" 등" if len(loose) > 5 else ""),
                      "reason": f"커밋과 다른 파일 {len(loose)}개{' 이상' if len(loose) >= 200 else ''}의 코드, 설정, 의존성, AI 도구 파일은 보지 않음. 커밋한 뒤 다시 점검하세요"})
    if spots := vague(report):
        names = list(dict.fromkeys(f"{f}: {MARK.sub('', n)}" for _, f, n, _ in spots))
        items.append({"area": "설정과 코드", "status": "일부 확인", "reason": f"읽었지만 값이나 내용을 알 수 없는 곳 {len(names)}곳: " + "; ".join(names[:5]) + (" 등" if len(names) > 5 else "")})
    for r in report.get("review", []):
        items.append({"area": "접근 제어", "status": "도구로 알 수 없음", "reason": r["text"] + " → AI 검토나 사람 검토가 필요합니다.",
                      "where": r["where"]})
    langs = (report["input"].get("languages") or {}).get("files", {})
    if langs.get("JavaScript·TypeScript"):
        items.append({"area": "JavaScript·TypeScript 코드", "status": "확인하지 않음", "reason": "위험한 작성법은 Prism이 점검하지 않습니다. 다른 도구의 결과(SARIF)를 넣어 함께 볼 수 있습니다."
                      + ("" if report["input"]["languages"].get("js_lockfile") else " 잠금 파일이 없어 의존성도 확인하지 못했습니다.")})
    if langs.get("그 밖의 언어"):
        items.append({"area": "그 밖의 언어 코드", "status": "확인하지 않음", "reason": "비밀값만 확인합니다. 의존성은 Trivy가 지원하는 파일만 봅니다."})
    if langs.get("GitHub Actions"):
        items.append({"area": "GitHub Actions", "status": "확인하지 않음", "reason": "자동 실행 파일의 권한과 바깥 입력을 쓰는 방법은 점검하지 않습니다."})
    return items


def counts(report):
    """영역별 비밀값 수. 측정한 영역만 센다. 확인하지 못한 영역은 None(0건이 아님)."""
    out = {}
    for area in ("source", "uncommitted", "history", "image"):
        a = report["areas"].get(area)
        if a and not (area == "uncommitted" and a["status"] == "not_applicable"):  # 커밋하지 않은 파일이 없는 것은 확인 못 함이 아니다
            out[area] = len(report["secrets"].get(area, [])) if a["status"] == "ok" else None
    return out


def measured(area):
    """끝까지 본 영역인가. 볼 파일이 없음을 점검기가 확인한 것도 본 것이다."""
    return area.get("status") == "ok" or area.get("status") == "not_applicable" and bool(area.get("tool"))


def fresh(findings, known):
    """이번에 새로 나온 발견: (영역, 규칙)마다 {파일: 그 자리의 이름들}. known: 앞에 있던 발견의 이름. '이 자리에는 해당 없음'은 문제가 옮겨진 것이 아니다."""
    out = {}
    for f in findings:
        if f["key"] not in known and f["category"] != "secret" and not f.get("aside"):
            out.setdefault((f["area"], TWIN.get(f["rule"], f["rule"])), {}).setdefault(f.get("file"), set()).add(spot(f))
    return out


def spot(f):
    """다른 파일로 옮겨도 남는 것. 의존성은 패키지다. 코드와 설정은 옮기며 이름과 문장을 함께 바꾸는 일이 많아(메서드를 함수로, Pod를 Deployment로) 규칙만 본다."""
    return f.get("package") or ""


COMMON = {"instance", "group", "cluster", "policy", "rule", "configuration", "attachment", "association"}  # 상관없는 자원끼리도 함께 쓰는 낱말
ALIAS = {"rds": "db", "alb": "lb", "elb": "lb", "asg": "autoscaling"}
# 이름에 같은 낱말이 없지만 같은 일을 하는 자원. 자원이 사라졌을 때만 본다: aws_instance를 aws_launch_template으로, kubernetes_pod를 kubernetes_deployment로
SAME_JOB = ({"instance", "launch", "spot"}, {"pod", "deployment", "daemonset", "daemon", "stateful", "replication", "job", "cron"})
TWIN = {"AWS-0130": "AWS-0028", "AWS-0008": "AWS-0131", "AWS-0026": "AWS-0131"}  # Trivy는 같은 문제에 자원의 종류마다 다른 번호를 붙인다(서버와 시작 템플릿의 IMDS, 디스크의 암호화)
# Compose의 규칙마다, 다른 서비스가 변수로 적으면 그리로 옮겼을 수 있는 설정(rules.vague의 set:)
SETTING = {"compose-db-port-published": "ports", "compose-admin-port-published": "ports", "compose-privileged": "privileged", "compose-dangerous-capability": "cap_add",
           "compose-host-namespace": "namespace", "compose-docker-socket": "volumes", "compose-default-password": "password"}


def family(words):
    """자원의 종류를 이루는 낱말. aws_security_group과 aws_vpc_security_group_ingress_rule은 security가 같다."""
    words = {ALIAS.get(x, x) for x in words if x}
    return words - COMMON or words


def block_of(f):
    """발견이 있던 자원이나 서비스의 이름. 0.4.0의 발견에는 없어 점검기가 적은 이름으로 짐작한다. 모듈까지만 적었으면 알 수 없다."""
    if f.get("block") or f.get("area") == "rules" and kind_of(f.get("file") or "") == "compose":
        return f.get("block") or re.split(r"[:.]", f.get("resource") or "")[0]
    name = re.sub(r"\[[^\]]*\]", "", re.sub(r"^(?:module\.[^.]+\.)+", "", f.get("resource") or ""))
    return "" if name.startswith("module.") or "." not in name else name


MARK = re.compile(r" #[0-9a-f]{8}$")  # 배포할 때 다른 값을 쓰는 자리의 기본값 표시(places.swapped). 사람에게는 보이지 않는다


class Doubt:
    """값을 알 수 없는 자리 가운데 앞 점검보다 늘어난 것에서, 사라진 발견이 옮겨 갔을 수 있는 자리를 찾는다.
    발견이 있던 자원(서비스, 파일)이 그대로 있으면 문제는 그 안에서 고친 것이다. 그 자원과 이어진 자리만 의심한다. 상관없는 곳에 변수가 하나 늘었다고 정말 고친 것까지 '비교 불가'로 두지 않는다.
    자원이 사라졌으면 어디로 옮겼는지 모르므로 넓게 의심한다. 발견과 자리가 모두 몇천 개일 수 있어, 견줄 이름마다 미리 나누어 둔다.
    dark: 지금 포트나 주소를 읽지 못한 보안 그룹 {(파일, 자원)}. 세지 못했으면 None."""

    def __init__(self, spots, kept, dark=None):
        self.at, self.kept, self.dark = {}, kept, dark
        for s in spots:
            kind, file, _, about = s
            here, how, rest = str(PurePosixPath(file).parent), *about.partition(":")[::2]
            keys = [(kind,)]
            if kind == "tf" and how == "is":
                words = family(rest.partition(".")[0].split("_")[1:])
                keys += [("set", file, rest)] * bool(MARK.search(s[2])) + [("block", file, rest), ("folder", here), *(("word", w) for w in words), *(("kin", here, w) for w in words)]
            elif kind == "tf":
                keys += [("open",), *(("to", x) for x in rest.split(",") if how == "to"), *(("made", here, w) for w in family(rest.split(",") if how == "from" else [x[1:] for x in rest.split(",") if x[:1] == "~"])), *([("loose", here)] if not how else [])]
            elif how in ("set", "rule"):
                keys += [(kind, how, rest), (kind, how, rest, here)]
            else:
                about = "" if how == "has" else about  # 이름이 다른 Compose 파일. 그 안에 있는 서비스마다 찾을 수 있게 한다
                keys += [(kind, file, "" if how == "has" else rest or how), (kind, "folder", here, about), (kind, "stem", PurePosixPath(file).stem), *([(kind, "about", x) for x in rest.split(",")] if how == "has" else [(kind, "about", about)])]
            for k in keys:
                if len(found := self.at.setdefault(k, [])) < 2 and (k[0] != "kin" or all(x[3].partition(".")[0] != about.partition(".")[0] for x in found)):
                    found.append(s)

    def where(self, f):
        """이 발견이 옮겨 갔을 수 있는 자리 (종류, 파일, 이름, 쓰임) 또는 None."""
        file = str(f.get("file") or "")
        block = (f.get("block") or "") if kind_of(file) == "yaml" else block_of(f)  # YAML의 이름은 0.4.0의 발견에 없다. 없으면 파일만 본다
        if not block and file.endswith((".json", ".template")) and str(f.get("rule")).startswith("AWS-"):  # JSON은 줄로 자원을 가릴 수 없다(한 줄로 적기도 한다). 점검기가 적은 CloudFormation 자원의 이름을 쓴다
            block = re.split(r"[.\[]", f.get("resource") or "")[0]
        here, kind = PurePosixPath(file), "code" if f.get("area") == "code" else kind_of(file)
        folder, stays = str(here.parent), places.note(file, block if kind in ("tf", "compose", "yaml") else "") in self.kept and bool(block or kind not in ("tf", "compose"))
        if kind == "tf":
            mine = block.partition(".")[0]
            words = family(mine.split("_")[1:])
            wide = words.union(*(g for g in SAME_JOB if words & g))
            ports = f.get("area") == "rules" or f.get("rule") == "AWS-0107"  # 보안 그룹의 규칙은 rules.py가 자원마다 따로 센다. 위험한 포트가 아님을 아는 것은 세지 않는다. .tofu와 JSON은 자원마다 세지 않는다
            clear = ports and self.dark is not None and file.endswith(".tf") and (file, block) not in self.dark
            keys = [("set", file, block)] + [("sg",)] * ports + ([*(("made", folder, w) for w in words), ("to", places.note(folder)), *([] if clear else [("block", file, block), ("loose", folder), *(("kin", folder, w) for w in words)])] if stays
                                        else [("open",), ("folder", folder), *(("word", w) for w in sorted(wide))] if mine else [("tf",)])
        elif kind == "code":
            keys = [("code", "folder", folder, ""), ("code", "stem", here.stem), ("code", "rule", str(f.get("rule"))), ("code", "rule", "?"), *[("code", "about", "")] * (not stays)][0 if stays else 2:]  # 파일이 없어졌으면 점검기가 읽지 않는 새 노트북은 어디에 있든 의심한다
        elif kind == "compose":
            setting = SETTING.get(f.get("rule"), "")  # 포트까지 변수로 여는 일은 드물어 어느 폴더든 본다
            keys = [("compose", file, block), ("compose", "folder", folder, ""), ("compose", "about", block), ("compose", "set", setting, *[folder] * (setting != "ports"))] if stays else [("compose",)]
        elif kind == "docker":
            keys = [("docker", file, "")] if stays else [("docker",)]
        else:
            keys = [("yaml", "about", ""), ("yaml", file, "ref")] if stays else [("yaml",)]
        return next((s for k in keys for s in self.at.get(k, ()) if k[0] != "kin" or not s[3].startswith(f"is:{mine}.")), None)


def kind_of(path):
    """설정 파일의 종류. 값을 다른 곳에 맡겼을 때, 같은 종류의 발견만 의심한다."""
    name = PurePosixPath(path).name
    return "tf" if name.endswith(places.TF) else "compose" if name.startswith(("docker-compose", "compose")) and name.endswith((".yml", ".yaml")) else "docker" if places.DOCKERFILE.fullmatch(name) else "yaml"


def vague(report):
    """읽었지만 값을 알 수 없는 자리 {(종류, 파일, 이름, 쓰임): 수}. 끝까지 세지 못했으면 None. 0.4.0의 점검은 세지 않았다."""
    rows = ((report or {}).get("input") or {}).get("vague", "")
    cut = [x.split("\t") for x in rows.split("\n") if x] if isinstance(rows, str) else None
    return cut if cut is None else {(*x[:3], x[4]): int(x[3]) for x in cut if len(x) == 5 and re.fullmatch(r"[0-9]{1,9}", x[3])}


def counted(report):
    """값을 알 수 없는 자리를 센 방법. 0: 0.5.0까지, 2: 0.6.0, 3: 0.7.0(위험한 기능을 다른 이름으로 부르는 코드까지)."""
    return ((report or {}).get("input") or {}).get("counted") or 0


def unseen(report):
    """앞의 발견이 있던 곳을 이번에도 정말 보았는지 답하는 함수를 만든다. 보지 못했으면 그 까닭, 보았으면 None.
    읽지 못한 폴더, 빼고 본 폴더로 옮겨진 파일, 버전을 지운 의존성, 값을 모르는 변수로 바꾼 설정을 고친 것으로 읽지 않는다."""
    names_of = lambda v, k: {x for x in (v.get(k) or "").split("\n") if x}  # noqa: E731
    lost_in = {k: (names_of(v, "paths"), names_of(v, "names"), v.get("more")) for k, v in (report["input"].get("blind") or {}).items()}
    package, now, past, kept = deps.unread(report["areas"].get("deps") or {}), vague(report), {}, set((report["input"].get("kept") or "").split("\n"))
    held = {a: set(x) for a, x in report["secrets"].items()}

    def why(f, was=None, new=None):
        """was: 이 발견이 마지막으로 나온 점검. new: 이번에 새로 나온 발견(fresh)."""
        path, area = str(f.get("file") or ""), f.get("area")
        if area in ("source", "uncommitted", "deps", "config", "code", "rules", "skills") and path:
            lost, names, more = lost_in.get("work" if area == "uncommitted" else "tree") or (set(), set(), False)
            here = PurePosixPath(path)
            if hit := next((str(d) for d in (here, *here.parents) if str(d) in lost), None):
                return f"이번에는 이 파일을 읽지 못했거나 빼고 봄({hit})"
            if here.name in names:
                return "빼고 본 폴더(build, dist 등)에 같은 이름의 파일이 있어 옮겨졌는지 알 수 없음"
            if more:
                return "빼거나 건너뛴 파일이 너무 많아 옮겨졌는지 알 수 없음. Git 저장소로 점검하면 커밋한 파일을 모두 봅니다"
        if came := (new or {}).get((area, TWIN.get(f.get("rule"), f.get("rule")))):
            if f.get("file") in came:
                return "같은 파일에 같은 규칙의 발견이 새로 나와, 고친 것인지 모양만 바뀐 것인지 알 수 없음"
            if to := next((str(k) for k, xs in came.items() if spot(f) in xs), None):
                return f"같은 규칙의 발견이 다른 파일에 새로 나와 옮겨진 것으로 보임({to})"
        if hit := next((a for a in {"source": ("source", "uncommitted"), "uncommitted": ("uncommitted", "source", "history")}.get(area, (area,)) if f.get("secret") in held.get(a, ())), None):  # 커밋하지 않은 파일을 그대로 커밋한 것은 고친 것이 아니다
            return f"같은 값이 {'이번 결과의 다른 자리' if hit == area else AREAS[hit]}에 남아 있음. 고친 것이 아님"
        if area in ("config", "rules", "code"):
            if id(was) not in past:  # 발견마다 다시 풀지 않는다
                before = vague(was) or {}
                if not counted(was):  # 앞 버전은 서비스마다 한 줄로 세었다. 그때 센 것보다 늘지 않았으면 새로 생긴 것이 아니다
                    lump = Counter()
                    for k, n in before.items():
                        lump[k[:3]] += n
                    before |= {k: n for k, n in (now or {}).items() if k[3].startswith("set:") and n <= lump[k[:3]]}
                past[id(was)] = (was, Doubt([k for k, n in (now or {}).items() if n > before.get(k, 0)], kept, {k[1:3] for k in now or () if k[0] == "sg"} if measured(report["areas"].get("rules") or {}) else None))
            if now is None:
                return "값을 알 수 없는 설정을 끝까지 세지 못함"
            if hit := past[id(was)][1].where(f):
                return f"값을 알 수 없는 곳이 {'새로 생겨' if counted(was) >= (3 if hit[0] == 'code' else 2) else '있는데 앞 버전의 점검은 이런 곳을 모두 세지 않아,'} 그리로 옮겨졌는지 알 수 없음({hit[1]}: {MARK.sub('', hit[2])})"
        if area == "skills":  # 줄을 eval이나 변수로 바꾸면 찾은 것이 사라진다. 그런 줄이 늘었으면 고쳤다고 하지 않는다
            old, cur = ({b["path"]: b for b in (r or {}).get("input", {}).get("skills") or []} for r in (was, report))
            for p, b in cur.items():
                o = old.get(p) or {}
                cut = None in (b["files"], b["unclear"]) or o and None in (o["files"], o["unclear"])
                if o and not cut and path not in held_by(o) | held_by(b):
                    continue
                if cut:
                    return f"파일이나 알 수 없는 줄이 너무 많아 끝까지 견주지 못함({p})"
                if hit := next((x for x in b["unclear"].split("\n") if x and x not in (o.get("unclear") or "").split("\n")), None):
                    return f"무엇을 하는지 글만으로 알 수 없거나 하지 말라는 예로 읽은 줄이 새로 생겨, 그리로 옮겨졌는지 알 수 없음({hit.partition(chr(9))[0]})"
        if area == "image_vuln" and (ids := (report["input"].get("image") or {}).get("ids")) and ids == (((was or {}).get("input") or {}).get("image") or {}).get("ids"):
            return "같은 이미지인데 취약점 자료에서 빠짐. 고친 것이 아님"
        return package(f) if area == "deps" else None
    return why


def held_by(b):
    """AI 도구 파일 묶음에 든 파일 {이름: 내용의 지문}. 너무 많아 적지 못했으면 빈 것."""
    return dict(x.rsplit("\t", 1) for x in (b.get("files") or "").split("\n") if "\t" in x)


def skill_rows(report, before=None):
    """AI 도구 파일의 묶음마다 앞 점검과 견준 것. 딸린 파일이 하나라도 다르면 '바뀜'이고, 읽지 못한 파일이 있으면 '확인 못 함'이다. 안전하다고 하지 않는다."""
    area = report["areas"].get("skills") or {}
    if area.get("status") in (None, "not_checked", "not_applicable"):
        return []
    was = before and (before["areas"].get("skills") or {}).get("status") in ("ok", "partial", "not_applicable") and same_source(before, report) and before.get("restored") == report.get("restored")
    old, out = {b["path"]: b for b in before["input"].get("skills") or []} if was else {}, []
    for b in report["input"].get("skills") or []:
        o, now = old.pop(b["path"], None), held_by(b)
        past = held_by(o) if o else {}
        diff = sorted(f for f in now.keys() | past.keys() if now.get(f) != past.get(f)) if o else []
        shut = [x for x in (b["unread"] or "").split("\n") if x]
        out.append({"path": b["path"], "kind": b["kind"], "digest": b["digest"][:12], "many": b["many"], "change": "견줄 앞 점검 없음" if not was else "새로 생김" if not o else "그대로" if o["digest"] == b["digest"] else "바뀜",
                    "changed": diff[:20], "unread": shut[:20], "state": "확인 못 함" if shut or b["unread"] is None else "읽음"})
    return out + [{"path": p, "kind": o["kind"], "digest": o["digest"][:12], "many": o["many"], "change": "없어짐", "changed": [], "unread": [], "state": ""} for p, o in old.items()]


def alike(a, b):
    """이름만 적힌 두 자료(zip, Git이 아닌 폴더)가 같은 프로젝트인가. 파일 목록의 견본(scan.sketch)이 절반 넘게 겹치고, 폴더 이름이 같거나 내용까지 같은 파일이 있어야 한다.
    app.zip이라는 이름만 같은 다른 프로젝트에 없는 발견을 고친 것으로 읽지 않는다."""
    one, two = (x.get("sketch") or {} for x in (a, b))
    folder = a.get("kind") == b.get("kind") == "folder" and a.get("name") == b.get("name")
    if not one or not two:
        return folder  # 0.4.0의 점검에는 견본이 없다

    def shared(k):
        x, y = set(one[k].split()), set(two[k].split())
        low = set(sorted(x | y)[:max(len(x), len(y))])  # 가장 작은 값만 남긴 견본이라, 합친 것에서도 가장 작은 만큼만 견준다
        return len(low & x & y) / max(1, min(len(low & x), len(low & y)))
    return shared("paths") > .5 and (folder or shared("same") > 0)


def whole_skill(before, after, f):
    """AI 도구 파일은 묶음마다 따로 본다. 다른 스킬에 읽지 못한 파일(PDF 등)이 있어도, 그것이 앞 점검과 똑같고 이 발견의 묶음을 모두 읽었으면 끝까지 본 것이다."""
    if f.get("area") != "skills" or not before or any(r["areas"].get("skills", {}).get("status") not in ("ok", "partial") or (r.get("input") or {}).get("skills_unsure") != 0 for r in (before, after)):
        return False
    old, seen = {b["path"]: b for b in before["input"].get("skills") or []}, False
    for b in after["input"].get("skills") or []:
        o, now = old.get(b["path"]) or {}, held_by(b)
        shut = None if b["unread"] is None else [x for x in b["unread"].split("\n") if x]
        mine = f.get("file") in now or f.get("file") in held_by(o)
        if shut is None or b["files"] is None or mine and (shut or o.get("unread")) or any(x not in now or now[x] != held_by(o).get(x) for x in shut):
            return False
        seen |= mine
    return seen or not any(f.get("file") in held_by(o) and o["unread"] for o in old.values())


def same_place(before, after, area, f=None):
    """같은 점검기와 규칙으로, 같은 저장소(이미지)의 같은 영역을 끝까지 본 두 점검인가."""
    a, b = before["areas"].get(area, {}), after["areas"].get(area, {})
    if not (measured(a) and measured(b) or f and whole_skill(before, after, f)) or any(a.get(k) != b.get(k) for k in ("tool", "version")) or before.get("rules_version") != after.get("rules_version") \
            or area in KEYED and before.get("restored") != after.get("restored"):  # 복원한 프로젝트는 비밀값 지문의 키가 달라, 같은 값도 다른 이름이 된다
        return False
    if area in ("image", "image_vuln"):
        return bool(image_identity(after)) and image_identity(before) == image_identity(after)
    return same_source(before, after)


def same_source(before, after):
    """같은 저장소나 폴더를 본 두 점검인가."""
    one, two = (r["input"].get("source") or {} for r in (before, after))
    return one["root"] == two["root"] if one.get("root") and two.get("root") else not one.get("root") and not two.get("root") and alike(one, two)


def image_identity(report):
    """이미지 이름(태그의 앞부분). 이름이 없으면 같은 이미지를 다시 만든 것인지 알 수 없다."""
    return sorted({t.rpartition(":")[0] for t in (report["input"].get("image") or {}).get("tags") or []}) or None


def compare(before, after):
    """같은 점검기·규칙 버전으로 같은 저장소(이미지)의 같은 영역을 다시 점검했을 때만 '재점검으로 확인됨'을 붙인다."""
    old = {f["key"]: f for f in before["findings"]}
    new = {f["key"]: f for f in after["findings"]}
    rows, blind, came = [], unseen(after), fresh(new.values(), old)
    for k, f in old.items():
        if k in new:
            rows.append({"key": k, "change": "remains", "finding": new[k]})
        elif why := blind(f, before, came) or (NOT_FIXED if f.get("aside") else None):
            rows.append({"key": k, "change": "incomparable", "finding": f, "why": why})
        elif same_place(before, after, f["area"], f):
            rows.append({"key": k, "change": "verified", "finding": f})
        else:
            rows.append({"key": k, "change": "incomparable", "finding": f,
                         "why": "점검기·규칙 버전이나 점검한 저장소·이미지가 다르거나, 이번에 그 영역을 확인하지 못함"})
    rows += [{"key": k, "change": "new", "finding": f} for k, f in new.items() if k not in old]
    return rows


CHANGE = {"remains": "남음", "verified": "재점검으로 확인됨", "incomparable": "비교 불가", "new": "새로 생김"}


def scan_table(report, judgment, before=None):
    """3.1의 표: 점검한 곳, 결과, 설명(임시 범위의 C 판정 포함)."""
    c, chk = counts(report), (judgment or {}).get("checks", {})
    st = CHECK_STATE

    def sec(area):
        n = c.get(area)
        return "확인 못 함" if n is None else "찾은 노출 없음(0건)" if n == 0 else f"비밀값 {n}건"

    off = [f for f in report["findings"] if aside(f)]
    fs = [f for f in report["findings"] if not aside(f)]
    code, read = [f for f in fs if f["area"] == "code"], report["areas"].get("deps", {}).get("read") or []
    some = {"partial": "(일부만 확인)", "stale": "(취약점 DB가 오래됨)"}
    none = lambda area, text: {"not_applicable": "파일 없음", "ok": text, **{k: text + v for k, v in some.items()}}.get(report["areas"].get(area, {}).get("status"), "확인 못 함")  # noqa: E731
    hist = (report["input"].get("source") or {}).get("commits")
    layers = sorted({f["layer"] for f in fs if f["area"] == "image" and f.get("layer") is not None})
    ai = [x for x in skill_rows(report, before) if x["change"] != "없어짐"]
    moved = [x["path"] for x in ai if x["change"] == "바뀜"]
    ai_note = "".join((f"앞 점검 뒤 바뀜 {len(moved)}개: {', '.join(moved[:3])}. " if moved else "", f"읽지 못한 파일이 있는 묶음 {n}개. " if (n := sum(x["state"] == "확인 못 함" for x in ai)) else "",
                       "읽기만 해서 무엇을 하는 줄인지 알립니다. 악성인지 판단하지 않고, 실행을 막지 못합니다"))
    rows = [
        ("현재 소스", sec("source"), f"C1 {st.get(chk.get('C1', {}).get('state'), '-')}. " + ("소스에서는 지워졌다" if c.get("source") == 0 and c.get("history") else "")),
        ("Git 이력", sec("history") + (f"(커밋 {hist}개 점검)" if hist else ""),
         f"C3 {st.get(chk.get('C3', {}).get('state'), '-')}. 저장소를 받은 사람은 예전 값을 볼 수 있다. 노출 범위를 기록하고 값을 교체해야 한다" if c.get("history") else ""),
        ("이미지", sec("image") + (f"({', '.join(str(n + 1) + '층' for n in layers)})" if layers else ""),
         f"C4 {st.get(chk.get('C4', {}).get('state'), '-')}. " + ("지운 파일이 이미지 안에 남아 있다" if c.get("image") else "")),
        ("의존성·Dockerfile·Terraform", ", ".join((none("deps", f"취약점 {sum(f['category'] == 'vuln' for f in fs)}건"), none("config", f"설정 {sum(f['area'] == 'config' for f in fs)}건"))),
         (f"의존성 파일 {len(read)}개에서 패키지 {sum(r['packages'] for r in read)}개를 읽음(개발용 {sum(r['dev'] for r in read)}개). " if read else "") + "먼저 고칠 순서로 묶어 표시"),
        ("Python 코드", none("code", ", ".join(sorted({f['rule'] for f in code})) or "찾은 것 없음"),
         (f"제품 코드 {sum(not f.get('test') for f in code)}건, 시험 코드 {sum(bool(f.get('test')) for f in code)}건. " if code else "") + "코드 위치와 고치는 방법 표시"),
        ("Compose·보안 그룹", none("rules", ", ".join(sorted({f['rule'] for f in fs if f['area'] == 'rules'})) or "찾은 것 없음"), "Prism 자체 규칙으로 찾음"),
        *([("AI 스킬·지시 파일", none("skills", f"묶음 {len(ai)}개에서 {sum(f['area'] == 'skills' for f in fs)}곳"), ai_note)] if "skills" in report["areas"] else []),
        *([("이 자리에는 해당 없음", f"{len(off)}건", "점검기가 적었지만 앞뒤를 다시 읽어 맞지 않음을 확인한 것. 발견마다 까닭을 보이고, 할 일에서는 뺌")] if off else []),
        ("확인하지 못한 것", "; ".join(r["route"] for r in report.get("review", [])) or "-", "도구로 알 수 없음. AI 검토나 사람 검토 필요"),
    ]
    return [{"where": a, "result": b, "note": n.strip()} for a, b, n in rows]

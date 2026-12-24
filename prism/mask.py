"""밖으로 나가는 글(보고서, CSV, AI)과 가져온 글에서 비밀값처럼 보이는 문자열과 내부 경로를 가린다."""
import re

# 점검한 코드의 글이 그대로 들어온다. 긴 글에서 시간이 제곱으로 늘지 않게, 겹쳐 시작하거나 끝없이 이어지는 식을 쓰지 않는다
SECRETISH = [re.compile(p) for p in (r"(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
                                     r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", r"gh[pousr]_[A-Za-z0-9]{30,}",
                                     r"(?i)(?:password|passwd|passphrase|pwd|secret|token|api[_-]?key|비밀번호|암호)[\"'`]?\s*[=:]\s*(?:\"[^\"\n]{4,500}(?:\"|$)|'[^'\n]{4,500}(?:'|$)|`[^`\n]{4,500}(?:`|$)|\S{4,})", r"(?i)\bbearer\s+\S{8,}",
                                     r"(?<=//)[^/\s:@]{0,100}:(?!\d{1,5}/)[^\s@]{1,200}(?=@)", r"[A-Za-z0-9+/=_-]{32,}")]
PATHISH = re.compile(r"(?:/home|/root|/tmp|/var|/Users|[A-Za-z]:\\)[^\s\"'<>]*")


def mask(text, name=False):
    """공유본에 비밀값처럼 보이는 문자열과 내부 경로를 남기지 않는다. name이면 규칙이나 파일의 이름이라, 길기만 하고 낱말로 된 것은 남긴다."""
    for p in SECRETISH[:-1]:
        text = p.sub("[가림]", text)
    text = SECRETISH[-1].sub(lambda m: m[0] if name and _words(m[0]) else "[가림]", text)
    return PATHISH.sub("[내부 경로]", text)


def _words(text):
    """낱말을 이어 만든 이름인가. 무작위 글자는 대소문자와 숫자가 자주 바뀌어 낱말의 평균 길이가 짧다."""
    parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+|[0-9]+", text)
    return bool(parts) and sum(map(len, parts)) / len(parts) >= 4 and sum(p.isdigit() for p in parts) <= 2


def mask_path(p):
    """저장소 안의 파일 위치. 폴더마다 따로 가려서, 긴 경로가 통째로 비밀값으로 보여 지워지지 않게 한다."""
    for q in SECRETISH[:-1]:  # /가 든 비밀번호는 나누면 모양을 잃는다
        p = q.sub("[가림]", p)
    if re.match(r"/|[A-Za-z]:\\", p):
        p = PATHISH.sub("[내부 경로]", p)
    return "/".join(mask(x, True) for x in p.split("/"))

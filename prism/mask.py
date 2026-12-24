"""밖으로 나가는 글(보고서, CSV, AI)과 가져온 글에서 비밀값처럼 보이는 문자열과 내부 경로를 가린다."""
import re

SECRETISH = [re.compile(p) for p in (r"(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}", r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
                                     r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", r"gh[pousr]_[A-Za-z0-9]{30,}",
                                     r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|비밀번호|암호)[\"'`]?\s*[=:]\s*\S{4,}", r"(?i)\bbearer\s+\S{8,}",
                                     r"(?<=//)[^/\s:@]*:[^/\s@]+(?=@)", r"[A-Za-z0-9+/=_-]{32,}")]
PATHISH = re.compile(r"(?:/home|/root|/tmp|/var|/Users|[A-Za-z]:\\)[^\s\"'<>]*")


def mask(text):
    """공유본에 비밀값처럼 보이는 문자열과 내부 경로를 남기지 않는다."""
    for p in SECRETISH:
        text = p.sub("[가림]", text)
    return PATHISH.sub("[내부 경로]", text)


def mask_path(p):
    """저장소 안의 파일 위치. 폴더마다 따로 가려서, 긴 경로가 통째로 비밀값으로 보여 지워지지 않게 한다."""
    return PATHISH.sub("[내부 경로]", p) if re.match(r"/|[A-Za-z]:\\", p) else "/".join(map(mask, p.split("/")))

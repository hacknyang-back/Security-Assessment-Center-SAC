"""판정 엔진 회귀 시험. 최종 교차 검토 9개 항목(STATUS.md)과 A05·A06·A13·A14·A19·A24·A28의 판정 부분.
참고 구현과 결과가 달라야 하는 곳은 참고 구현의 결과도 함께 확인해, 시험이 실제 차이를 잡는지 보인다."""
import copy
import importlib.util
import json
from pathlib import Path

import pytest

from prism.judge import CHECKS, image_match, judge, judge_lesson, when

FX = Path(__file__).parent / "fixtures"
_spec = importlib.util.spec_from_file_location("reference_judge", FX / "chain/reference_judge.py")
ref = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ref)


def T(m):
    return f"2026-12-22T{9 + m // 60:02d}:{m % 60:02d}:00+09:00"


IMG = {"config": "sha256:cfg3", "index": "sha256:idx3"}
SCOPE = {"rev": "S2", "project": "p1", "commit": "c2", "image": IMG, "instances": ["app-a", "app-b"]}
AS = T(40)


def good():
    return copy.deepcopy([
        {"id": "O1", "at": T(1), "kind": "source_scan", "grade": "measured", "commit": "c2", "status": "ok", "secrets": []},
        {"id": "O2", "at": T(2), "kind": "history_scan", "grade": "measured", "commit": "c2", "status": "ok",
         "secrets": ["s1", "s2"], "critical": ["s2"]},
        {"id": "O3", "at": T(3), "kind": "image_scan", "grade": "measured", "image": IMG, "revision": "c2", "status": "ok", "secrets": []},
        {"id": "O4", "at": T(4), "kind": "rotation", "grade": "statement", "secret": "s1", "by": "u1"},
        {"id": "O5", "at": T(5), "kind": "rotation", "grade": "statement", "secret": "s2", "by": "u1"},
        {"id": "O6", "at": T(6), "kind": "exposure", "grade": "statement", "secrets": ["s1", "s2"], "by": "u1"},
        {"id": "O7", "at": T(7), "kind": "deploy", "grade": "tool", "instance": "app-a", "image": {"index": "sha256:idx3"}},
        {"id": "O8", "at": T(8), "kind": "deploy", "grade": "tool", "instance": "app-b", "image": {"index": "sha256:idx3"}},
        {"id": "O9", "at": T(20), "kind": "verify", "grade": "tool", "refs": ["O7", "O8"], "status": "ok"},
    ])


def states(r):
    return [r["checks"][c]["state"] for c in CHECKS]


def test_baseline_passes():
    r = judge(SCOPE, good(), AS)
    assert states(r) == ["PASS"] * 6 and r["eligible"] and r["outcome"] == "review_ready"
    assert r["checks"]["C6"]["evidence"] == ["O7", "O8", "O9"]


# 1. 관측 시각, 반입 시각, 판정 시점
def test_conflict_imported_later_does_not_change_past_judgment():
    late = {**good()[7], "image": {"index": "sha256:old"}, "imported_at": T(30)}  # 같은 ID, 다른 내용, 나중에 반입
    obs = good() + [late]
    assert judge(SCOPE, obs, T(25))["eligible"]
    now = judge(SCOPE, obs, T(31))
    assert now["conflict"] and "O8" in now["conflicts"] and not now["eligible"]


def test_conflict_observed_later_does_not_change_past_judgment():
    obs = good() + [{**good()[7], "at": T(30), "image": {"index": "sha256:old"}}]
    assert judge(SCOPE, obs, T(25))["eligible"]
    assert not ref.judge({**SCOPE, "image": "x"}, [{**o, "image": "x"} if "image" in o else o for o in obs], T(25))["eligible"]


def test_old_record_uploaded_later_does_not_roll_back_current_state():
    obs = good() + [{"id": "L1", "at": T(5), "imported_at": T(35), "kind": "deploy", "grade": "tool",
                     "instance": "app-b", "image": {"index": "sha256:old"}}]
    assert judge(SCOPE, obs, T(36))["eligible"]  # 관측 시각으로는 O8이 여전히 최신


def test_newer_observation_uploaded_late_holds_now_but_keeps_past():
    obs = good() + [{"id": "L2", "at": T(9), "imported_at": T(35), "kind": "deploy", "grade": "tool",
                     "instance": "app-b", "image": {"index": "sha256:old"}}]
    assert judge(SCOPE, obs, T(30))["eligible"]  # 반입 전 시점의 판정은 그대로
    assert judge(SCOPE, obs, T(36))["checks"]["C5"]["state"] == "FAIL"  # O8 뒤의 관측이므로 지금은 보류


def test_unknown_commit_never_matches():
    obs = good()
    obs[0]["commit"] = obs[1]["commit"] = None  # .git 없는 zip: 어느 커밋의 소스인지 모름
    r = judge({**SCOPE, "commit": None}, obs, AS)
    assert r["checks"]["C1"]["state"] == "NOT_TESTED" and r["checks"]["C3"]["state"] == "NOT_TESTED" and not r["eligible"]


def test_judgment_requires_timezone_on_as_of():
    with pytest.raises(ValueError):
        judge(SCOPE, good(), "2026-12-22T10:00:00")


# 2. 재검증 실행 문제와 요건 미충족
@pytest.mark.parametrize("status,reason", [("timeout", "시간 초과"), ("aborted", "중단"), ("error", "실행 실패"),
                                          ("failed", "실행 실패"), ("weird", "상태를 알 수 없음")])
def test_verify_run_problems_are_not_fail(status, reason):
    obs = good()
    obs[8]["status"] = status
    c6 = judge(SCOPE, obs, AS)["checks"]["C6"]
    assert c6["state"] == "NOT_TESTED" and reason in c6["reason"] and c6["need"]
    if status == "timeout":  # 참고 구현은 ok 외 모든 상태를 FAIL로 본다
        assert ref.judge({**SCOPE, "image": "i"}, [{**o, "image": "i"} if "image" in o else o for o in obs], AS)["checks"]["C6"]["state"] == "FAIL"


def test_verify_unmet_is_fail():
    obs = good()
    obs[8]["status"] = "unmet"
    assert judge(SCOPE, obs, AS)["checks"]["C6"]["state"] == "FAIL"


def test_scan_run_problems_have_distinct_reasons():
    for status, reason in [("timeout", "시간 초과"), ("aborted", "중단"), ("failed", "실행 실패")]:
        obs = good()
        obs[2]["status"] = status
        c4 = judge(SCOPE, obs, AS)["checks"]["C4"]
        assert c4["state"] == "NOT_TESTED" and reason in c4["reason"]


# 3. 관련 없는 교체, 다른 대상의 재검증
def test_unrelated_rotation_after_verify_is_ignored():
    obs = good() + [{"id": "R9", "at": T(25), "kind": "rotation", "grade": "statement", "secret": "zz", "by": "u1"}]
    assert judge(SCOPE, obs, AS)["eligible"]
    flat = [{**o, "image": "i"} if "image" in o else o for o in obs]
    assert not ref.judge({**SCOPE, "image": "i"}, flat, AS)["eligible"]


def test_related_rotation_after_verify_reopens_c6():
    obs = good() + [{"id": "R9", "at": T(25), "kind": "rotation", "grade": "statement", "secret": "s1", "by": "u1"}]
    c6 = judge(SCOPE, obs, AS)["checks"]["C6"]
    assert c6["state"] == "NOT_TESTED" and c6["stale"]


def test_verify_of_other_target_is_ignored():
    obs = good() + [
        {"id": "Z1", "at": T(21), "kind": "deploy", "grade": "tool", "instance": "app-z", "image": {"index": "sha256:zz"}},
        {"id": "Z2", "at": T(22), "kind": "verify", "grade": "tool", "refs": ["Z1"], "status": "unmet"},
    ]
    r = judge(SCOPE, obs, AS)
    assert r["eligible"] and r["checks"]["C6"]["evidence"] == ["O7", "O8", "O9"]
    flat = [{**o, "image": "i"} if "image" in o else o for o in obs]
    assert ref.judge({**SCOPE, "image": "i"}, flat, AS)["checks"]["C6"]["state"] != "PASS"


def test_stale_only_when_this_scope_had_a_verify():
    obs = [o for o in good() if o["kind"] != "verify"] + [
        {"id": "Z1", "at": T(21), "kind": "deploy", "grade": "tool", "instance": "app-z", "image": {"index": "sha256:zz"}},
        {"id": "Z2", "at": T(22), "kind": "verify", "grade": "tool", "refs": ["Z1"], "status": "ok"}]
    c6 = judge(SCOPE, obs, AS)["checks"]["C6"]
    assert c6["state"] == "NOT_TESTED" and not c6["stale"]


# 4. 존재하지 않는 참조, 다른 프로젝트·범위의 근거
def test_dangling_reference_blocks_auto_completion():
    obs = good()
    obs[8]["refs"] = ["O7", "O8", "O99"]
    r = judge(SCOPE, obs, AS)
    assert r["checks"]["C6"]["state"] == "NOT_TESTED" and not r["eligible"]
    assert any("O99" in i["reason"] for i in r["invalid"])


def test_other_project_evidence_is_rejected_and_blocks():
    obs = [o for o in good() if o["id"] != "O5"] + [{**good()[4], "project": "p2"}]
    r = judge(SCOPE, obs, AS)
    assert r["checks"]["C2"]["state"] == "PARTIAL"  # 다른 프로젝트의 교체 기록은 쓰지 않는다
    assert {"id": "O5", "reason": "다른 프로젝트의 근거"} in r["invalid"] and not r["eligible"]


def test_other_environment_record_is_other_target():
    obs = good() + [{"id": "E1", "at": T(30), "kind": "deploy", "grade": "tool", "instance": "app-b",
                     "image": {"index": "sha256:old"}, "environment": "staging"}]
    r = judge({**SCOPE, "environment": "production"}, obs, AS)
    assert r["eligible"] and r["excluded"] == [{"id": "E1", "reason": "다른 환경의 기록"}]


def test_record_without_timezone_holds():
    obs = good() + [{"id": "N1", "at": "2026-12-22T09:30:00", "kind": "rotation", "grade": "statement", "secret": "s1", "by": "u1"}]
    r = judge(SCOPE, obs, AS)
    assert not r["eligible"] and r["invalid"][0]["id"] == "N1"


def test_withdrawn_record_is_ignored_only_after_withdrawal():
    bad = {**good()[8], "id": "O9b", "at": T(21), "status": "unmet", "withdrawn_at": T(30)}
    obs = good() + [bad]
    assert judge(SCOPE, obs, T(25))["checks"]["C6"]["state"] == "FAIL"
    assert judge(SCOPE, obs, T(31))["eligible"]


# 5. 같은 시각의 다른 시간대 표기
def test_same_instant_in_other_timezone_is_same_record():
    dup = {**good()[0], "at": "2026-12-22T00:01:00Z"}
    assert judge(SCOPE, good() + [dup], AS)["eligible"]
    flat = [{**o, "image": "i"} if "image" in o else o for o in good() + [dup]]
    assert not ref.judge({**SCOPE, "image": "i"}, flat, AS)["eligible"]


def test_same_instant_two_ids_different_notation_is_not_conflict():
    twin = {**good()[7], "id": "O8z", "at": "2026-12-22T00:08:00+00:00"}
    r = judge(SCOPE, good() + [twin], AS)
    assert not r["conflict"] and r["checks"]["C5"]["state"] == "PASS"


def test_when_normalizes():
    assert when("2026-12-22T09:00:00+09:00") == when("2026-12-22T00:00:00Z") and when("2026-12-22T09:00:00") is None


# 6. 이미지 식별자 종류 (A24)
def test_image_match_kinds():
    assert image_match({"config": "a", "index": "b"}, {"index": "b"}) is True
    assert image_match({"config": "a"}, {"config": "z"}) is False
    assert image_match({"config": "a"}, {"index": "b"}) is None
    assert image_match({"manifest": ["m1", "m2"]}, {"manifest": "m2"}) is True
    assert image_match("img2", "img2") is True and image_match("img2", {"config": "img2"}) is None


def test_incomparable_deploy_is_not_fail():
    obs = good()
    obs[7]["image"] = {"manifest": "sha256:m"}
    c5 = judge(SCOPE, obs, AS)["checks"]["C5"]
    assert c5["state"] == "PARTIAL" and "대조 불가" in c5["reason"]
    obs[6]["image"] = {"manifest": "sha256:m"}
    c5 = judge(SCOPE, obs, AS)["checks"]["C5"]
    assert c5["state"] == "NOT_TESTED" and "대조 불가" in c5["reason"]


def test_real_mismatch_is_fail():
    obs = good()
    obs[7]["image"] = {"index": "sha256:old", "manifest": "sha256:m"}
    assert judge(SCOPE, obs, AS)["checks"]["C5"]["state"] == "FAIL"


def test_config_and_index_differ_but_same_image():
    scope = {**SCOPE, "image": {"config": "sha256:cfg3", "index": "sha256:idx3", "manifest": ["sha256:p1"]}}
    obs = good()
    obs[2]["image"] = scope["image"]
    obs[6]["image"] = {"index": "sha256:idx3", "manifest": "sha256:p1"}  # docker inspect (containerd 저장소)
    obs[7]["image"] = {"config": "sha256:cfg3"}  # 예전 저장소의 docker inspect
    assert judge(scope, obs, AS)["eligible"]


# 8. 찾은 노출 없음
def test_no_secret_found_is_not_remediation_complete():
    obs = [o for o in good() if o["kind"] not in ("rotation", "exposure")]
    obs[1]["secrets"], obs[1]["critical"] = [], []
    obs[1]["coverage"] = {"commits": 2}
    r = judge(SCOPE, obs, AS)
    assert states(r) == ["PASS"] * 6
    assert r["outcome"] == "none_found" and not r["eligible"] and r["exposed"] == 0
    assert r["checks"]["C2"]["basis"] == "none_found" and r["checks"]["C3"]["basis"] == "none_found"
    assert r["checks"]["C1"]["limits"] and r["checks"]["C3"]["coverage"] == {"commits": 2}


def test_remediated_exposure_is_labeled_differently():
    r = judge(SCOPE, good(), AS)
    assert r["checks"]["C2"]["basis"] == "rotated" and r["outcome"] == "review_ready"


# 9. 오탐 처리 기록과 중요 인증정보의 별도 검토
def noisy():
    obs = good()
    obs[2]["secrets"], obs[2]["critical"] = ["g1", "k1"], ["k1"]  # g1: 공개 GPG 키 같은 값, k1: 클라우드 키처럼 보이는 값
    return obs


def test_dismissal_is_recorded_with_reason_person_time():
    obs = noisy() + [{"id": "D1", "at": T(10), "kind": "dismiss", "grade": "statement", "secret": "g1", "reason": "python 이미지의 공개 GPG_KEY", "by": "u1"},
                     {"id": "D2", "at": T(11), "kind": "dismiss", "grade": "statement", "secret": "g1", "by": "u1"}]
    r = judge(SCOPE, obs, AS)
    d1, d2 = r["dismissals"]
    assert d1["effective"] and d1["by"] == "u1" and d1["reason"] and d1["at"] == "2026-12-22T00:10:00+00:00"
    assert not d2["effective"] and "이유" in d2["note"]
    assert r["dismissed"] == 1 and r["checks"]["C4"]["state"] == "FAIL"  # k1이 남음


def test_critical_secret_needs_separate_review_by_other_person():
    base = noisy() + [{"id": "D1", "at": T(10), "kind": "dismiss", "grade": "statement", "secret": "g1", "reason": "공개 값", "by": "u1"},
                      {"id": "D2", "at": T(11), "kind": "dismiss", "grade": "statement", "secret": "k1", "reason": "시험용 문자열", "by": "u1"}]
    r = judge(SCOPE, base, AS)
    assert r["checks"]["C4"]["state"] == "FAIL" and not r["dismissals"][1]["effective"]
    self_review = base + [{"id": "V1", "at": T(12), "kind": "dismiss_review", "grade": "statement", "dismiss": "D2", "by": "u1", "reason": "확인", "decision": "confirm"}]
    r = judge(SCOPE, self_review, AS)
    assert r["checks"]["C4"]["state"] == "FAIL" and "같은 사람" in r["dismissals"][1]["note"]
    reject = base + [{"id": "V2", "at": T(12), "kind": "dismiss_review", "grade": "statement", "dismiss": "D2", "by": "u2", "reason": "실제 키 형식", "decision": "reject"}]
    assert judge(SCOPE, reject, AS)["checks"]["C4"]["state"] == "FAIL"
    confirm = base + [{"id": "V3", "at": T(12), "kind": "dismiss_review", "grade": "statement", "dismiss": "D2", "by": "u2", "reason": "문서 예시 값", "decision": "confirm"}]
    r = judge(SCOPE, confirm, AS)
    assert r["checks"]["C4"]["state"] == "PASS" and r["dismissals"][1]["reviewed_by"] == "u2" and r["dismissed"] == 2


# 재검토(2026-12-23)에서 재현한 결함. 고치기 전에는 모두 실패했다(docs/DECISIONS.md D-J11~D-J17)
def dismiss(i, m, secret, by="u1"):
    return {"id": i, "at": T(m), "kind": "dismiss", "grade": "statement", "secret": secret, "reason": "공개 값", "by": by}


def review(i, m, target, by, decision):
    return {"id": i, "at": T(m), "kind": "dismiss_review", "grade": "statement", "dismiss": target, "by": by, "reason": "확인", "decision": decision}


@pytest.mark.parametrize("refs", [["O99"], []])
@pytest.mark.parametrize("status", ["unmet", "ok"])
def test_verify_with_unknown_target_is_not_silently_ignored(refs, status):
    """대상을 알 수 없는 재검증은 '다른 대상'이 아니다. 조용히 버리면 미충족 결과를 놓치고 완료로 판정한다(항목 4)."""
    obs = good() + [{"id": "X1", "at": T(25), "kind": "verify", "grade": "tool", "refs": refs, "status": status}]
    r = judge(SCOPE, obs, AS)
    assert r["checks"]["C6"]["state"] == "NOT_TESTED" and not r["eligible"]
    if refs:
        assert any("O99" in i["reason"] for i in r["invalid"])
    assert judge(SCOPE, obs + [{**good()[8], "id": "O10", "at": T(30)}], AS)["eligible"]  # 올바른 재검증을 다시 넣으면 풀린다


@pytest.mark.parametrize("grade", [None, "", "guess"])
def test_verify_without_known_grade_does_not_pass(grade):
    obs = good()
    obs[8]["grade"] = grade
    r = judge(SCOPE, obs, AS)
    assert r["checks"]["C6"]["state"] == "NOT_TESTED" and not r["eligible"]


@pytest.mark.parametrize("at", ["0001-01-01T00:00:00+09:00", "9999-12-31T23:59:59-09:00"])
def test_out_of_range_time_is_invalid_not_crash(at):
    r = judge(SCOPE, good() + [{**good()[3], "id": "Y1", "at": at}], AS)
    assert r["invalid"][0]["id"] == "Y1" and not r["eligible"]


def test_split_reviews_at_same_time_do_not_depend_on_order():
    votes = [review("V1", 12, "D2", "u2", "confirm"), review("V2", 12, "D2", "u3", "reject")]
    base = noisy() + [dismiss("D1", 10, "g1"), dismiss("D2", 11, "k1")]
    for order in (votes, votes[::-1]):
        r = judge(SCOPE, base + order, AS)
        assert r["checks"]["C4"]["state"] == "FAIL" and not r["eligible"]
    both = [votes[0], review("V2", 12, "D2", "u3", "confirm")]
    assert judge(SCOPE, base + both, AS)["checks"]["C4"]["state"] == "PASS"


def test_later_rejection_of_same_value_overrides_older_confirm():
    base = noisy() + [dismiss("D1", 10, "g1"), dismiss("D2", 11, "k1"), review("V1", 12, "D2", "u2", "confirm")]
    assert judge(SCOPE, base, AS)["checks"]["C4"]["state"] == "PASS"
    r = judge(SCOPE, base + [dismiss("D3", 13, "k1", "u3"), review("V2", 14, "D3", "u4", "reject")], AS)
    assert r["checks"]["C4"]["state"] == "FAIL" and not r["eligible"]


@pytest.mark.parametrize("check,drop,secrets", [("C2", "rotation", []), ("C3", "exposure", []), ("C1", None, ["s1"])])
def test_not_applicable_cannot_hide_measured_evidence(check, drop, secrets):
    """적용 제외 진술로 측정된 노출을 건너뛰면 항목 9의 별도 검토도 우회된다."""
    obs = [o for o in good() if o["kind"] != drop]
    obs[0]["secrets"] = secrets
    r = judge({**SCOPE, "not_applicable": {check: {"reason": "시험용이라 필요 없음", "by": "u1"}}}, obs, AS)
    assert r["checks"][check]["state"] != "NOT_APPLICABLE" and not r["eligible"]
    assert "적용 제외" in r["checks"][check]["reason"] and r["not_applicable"] == []


def test_exposed_target_commit_reopens_image_deploy_and_verify():
    """5.3: C1이 다시 미충족이면 그 커밋의 이미지(C4)와 이를 전제로 한 C5·C6도 재검토한다."""
    obs = good() + [{**good()[0], "id": "O1b", "at": T(30), "secrets": ["s1"]}]
    r = judge(SCOPE, obs, AS)
    assert states(r) == ["FAIL", "PASS", "PASS", "NOT_TESTED", "NOT_TESTED", "NOT_TESTED"]
    assert [c for c in CHECKS if r["checks"][c]["stale"]] == ["C4", "C5", "C6"]
    assert judge(SCOPE, obs, T(25))["eligible"]


def test_all_dismissed_is_not_described_as_nothing_found():
    obs = [o for o in good() if o["kind"] not in ("rotation", "exposure")]
    obs[1]["critical"] = []
    r = judge(SCOPE, obs + [dismiss("D1", 10, "s1"), dismiss("D2", 11, "s2")], AS)
    assert r["outcome"] == "none_found" and not r["eligible"] and r["dismissed"] == 2
    for c in ("C2", "C3"):
        assert "오탐" in r["checks"][c]["reason"] and "2건" in r["checks"][c]["reason"]


def test_same_index_other_platform_is_a_real_mismatch():
    scope = {"config": "sha256:amd", "index": "sha256:i", "manifest": ["sha256:m-amd"]}
    assert image_match({"index": "sha256:i", "manifest": "sha256:m-arm"}, scope) is False
    assert image_match({"index": "sha256:i", "config": "sha256:arm"}, scope) is False
    assert image_match({"index": "sha256:i"}, scope) is True
    assert image_match({"index": "sha256:other", "config": "sha256:amd"}, scope) is True  # 내용이 같은 이미지를 다시 묶은 경우


# A05, A06, A13, A19
def test_statement_only_never_passes():
    obs = [{**o, "grade": "statement"} for o in good()]
    r = judge(SCOPE, obs, AS)
    assert not r["eligible"] and r["checks"]["C1"]["state"] == "NOT_TESTED" and r["checks"]["C6"]["state"] == "NOT_TESTED"


def test_same_id_conflict_is_preserved_and_blocks():
    obs = good() + [{**good()[0], "secrets": ["s9"]}]
    r = judge(SCOPE, obs, AS)
    assert r["conflicts"] == ["O1"] and r["checks"]["C1"]["state"] == "NOT_TESTED" and not r["eligible"]


def test_new_verify_based_on_previous_deploy_keeps_past_and_holds_now():
    obs = good() + [{"id": "B2", "at": T(25), "kind": "deploy", "grade": "tool", "instance": "app-b", "image": {"index": "sha256:idx3"}},
                    {"id": "V2", "at": T(30), "kind": "verify", "grade": "tool", "refs": ["O7", "O8"], "status": "ok"}]
    assert judge(SCOPE, obs, T(21))["eligible"]
    c6 = judge(SCOPE, obs, AS)["checks"]["C6"]
    assert c6["state"] == "NOT_TESTED" and c6["stale"] and "B2" not in c6["evidence"]


def test_not_applicable_needs_reason_and_author():
    obs = [o for o in good() if o["kind"] not in ("deploy", "verify")]
    na = {"C5": {"reason": "배포하지 않는 라이브러리", "by": "u1"}, "C6": {"reason": "배포하지 않는 라이브러리", "by": "u1"}}
    r = judge({**SCOPE, "instances": [], "not_applicable": na}, obs, AS)
    assert r["not_applicable"] == ["C5", "C6"] and r["eligible"]
    r = judge({**SCOPE, "instances": [], "not_applicable": {"C5": {"reason": "x"}}}, obs, AS)
    assert r["checks"]["C5"]["state"] == "NOT_TESTED" and not r["eligible"]


# 3.2 수업용 판정과 A14
def lesson(name):
    j = json.loads((FX / "lesson" / name).read_text())
    return {"rev": j["scope_revision"], "commit": j["expected_commit"], "image": j["expected_image"],
            "instances": j["required_instances"]}, j["records"]


@pytest.mark.parametrize("i,name", [(0, "01.json"), (1, "02.json"), (2, "03.json")])
def test_lesson_matches_expected(i, name):
    want = json.loads((FX / "lesson/expected.json").read_text())[i]
    scope, rows = lesson(name)
    r = judge_lesson(scope, rows, "2026-12-22T12:00:00+09:00")
    assert {"unique": r["unique"], "states": states(r), "stale": [c for c in CHECKS if r["checks"][c]["stale"]],
            "eligible": r["eligible"]} == {k: want[k] for k in ("unique", "states", "stale", "eligible")}


def test_lesson_swapped_servers_are_blocked():
    scope, rows = lesson("02.json")
    for r in rows:
        if r["id"] in ("E04", "E08"):
            r["subject"] = {"app-a": "app-b", "app-b": "app-a"}[r["subject"]]
    j = judge_lesson(scope, rows, "2026-12-22T12:00:00+09:00")
    assert j["checks"]["C5"]["state"] == "FAIL" and j["checks"]["C6"]["state"] == "NOT_TESTED" and not j["eligible"]


def test_lesson_removed_rotation_only_affects_c2_c6():
    scope, rows = lesson("02.json")
    j = judge_lesson(scope, [r for r in rows if r["id"] != "E06"], "2026-12-22T12:00:00+09:00")
    assert states(j)[:5] == ["PASS", "NOT_TESTED", "PASS", "PASS", "PASS"] and j["checks"]["C6"]["state"] == "NOT_TESTED"
    assert any("E06" in i["reason"] for i in j["invalid"]) and not j["eligible"]


def test_lesson_does_not_branch_on_ids():
    scope, rows = lesson("02.json")
    ren = {r["id"]: f"X{n}" for n, r in enumerate(rows)}
    moved = [{**r, "id": ren[r["id"]], "refs": "|".join(ren[x] for x in r["refs"].split("|") if x)} for r in rows]
    assert judge_lesson(scope, moved, "2026-12-22T12:00:00+09:00")["eligible"]


def test_many_servers_stay_fast():
    import time
    names = [f"s{n}" for n in range(3000)]
    obs = [o for o in good() if o["kind"] not in ("deploy", "verify")]
    obs += [{"id": f"d{n}", "at": T(8), "kind": "deploy", "grade": "tool", "instance": n, "image": IMG} for n in names]
    t = time.perf_counter()
    r = judge({**SCOPE, "instances": names}, obs, AS)
    assert r["checks"]["C5"]["state"] == "PASS" and time.perf_counter() - t < 3

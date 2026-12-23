"""배포된 3티어(Phase 3A)를 브라우저로 끝까지 쓴다: 점검 → 서버 자료 → 계층 정하기 → 승인 → 소유 확인 → 외부 확인 → 비교 → 승인 취소.
사이트는 이 컴퓨터의 루프백에 띄운 가상 3티어(tests/shop3.py)뿐이다. PRISM_SHOTS=폴더 를 주면 화면을 저장한다."""
import json
import re

from .shop3 import ENV_FILE, Shop
from .test_browser import SIZES, expect, nav, new_project, page, panel, pick, pytestmark, scan, shot, site  # noqa: F401
from .test_deploy import COMPOSE, SECRET, THREE, collect


def cell(page, tier, name):
    return panel(page, tier).get_by_role("region", name=name, exact=True)


def test_three_tiers_from_scan_to_revoked_approval(site, page, tmp_path):  # noqa: F811
    src = site.allowed / "live-shop"
    src.mkdir()
    (src / "docker-compose.yml").write_text(COMPOSE)
    (src / "Dockerfile").write_text("FROM python:3.12-slim\nUSER app\n")
    new_project(page, "배포된 쇼핑몰")
    nav(page, "3티어 비교")
    for t in ("web", "app", "db"):
        for name in ("선언", "외부에서 본 것", "서버에서 본 것"):
            expect(cell(page, t, name)).to_contain_text("확인 안 함")
    shot(page, "live-0-empty")
    nav(page, "점검하기")
    pick(page, "소스", "이 폴더 고르기", "live-shop")
    scan(page)

    nav(page, "서버 자료")
    raw, _ = collect(tmp_path, THREE)
    page.get_by_label("서버 이름").fill("vm-1")
    page.get_by_label("host.json").set_input_files({"name": "host.json", "mimeType": "application/json", "buffer": raw})
    page.get_by_role("button", name="내용 확인하기").click()
    draft = panel(page, "vm-1: 저장하기 전에 확인")
    expect(draft).to_contain_text("DB_PASSWORD")
    assert SECRET not in page.content()
    shot(page, "live-1-host")
    draft.get_by_role("button", name="이 자료 저장").click()
    page.get_by_role("link", name="3티어 비교에서 계층을 정하세요.").click()
    links = panel(page, "무엇이 어느 계층인가요?")
    expect(links).to_contain_text("8개는 아직 정하지 않아")
    expect(cell(page, "db", "서버에서 본 것")).to_contain_text("확인 안 함")  # 짐작만으로 채우지 않는다
    links.get_by_role("button", name="계층 저장").click()
    expect(cell(page, "db", "서버에서 본 것")).to_contain_text("문제 있음")
    expect(panel(page, "db")).to_contain_text("Compose에는 없는 공개 포트 3306")

    nav(page, "사이트 외부 확인")
    shop = Shop(tmp_path, db_port=3306, app=True, routes={"/.env": {"body": ENV_FILE}})
    page.get_by_label("확인할 주소").fill(shop.url)
    for k, v in {"소유자": "가상 학생", "승인한 사람": "가상 교수", "연락처": "lab-101", "종료일": "2099-12-31", "요청 한도": "20"}.items():
        page.get_by_label(k, exact=True).fill(v)
    page.get_by_label("앱 포트 하나").check()
    page.get_by_label("앱 포트", exact=True).fill(str(shop.app_port))
    page.get_by_label("서버가 있는 곳").select_option(label="네이버 클라우드")
    expect(page.get_by_label("네이버 클라우드와 사전 협의한 기록")).to_be_visible()
    page.get_by_label("서버가 있는 곳").select_option(label="직접 운영하는 서버(클라우드 아님)")
    page.get_by_role("button", name="승인 기록 만들기").click()
    now = panel(page, "승인 버전 1")
    expect(now).to_contain_text("prism-owner.txt")
    token = re.search(r"\b[0-9a-f]{32}\b", now.inner_text()).group(0)
    begin = now.get_by_role("button", name="외부 확인 시작")
    expect(begin).to_be_disabled()  # 정책을 다시 확인했다고 표시해야 누를 수 있다
    runs = panel(page, "외부 확인 기록")

    now.get_by_role("checkbox").check()
    begin.click()  # 내부망을 승인하지 않은 채로 시작: 사이트에 아무것도 보내지 않는다
    expect(runs).to_contain_text("시작 안 함", timeout=20_000)
    expect(runs).to_contain_text("내부망은 그 IP를 승인 기록에 따로 적은 경우에만")
    shot(page, "live-2-refused")
    now.get_by_role("checkbox").check()
    page.get_by_text("주소, 기간, 항목을 바꿔 새 버전 만들기").click()
    page.get_by_text("내부망에 있는 서버인가요?").click()
    page.get_by_label("승인한 내부 IP").fill(shop.ip)
    page.get_by_role("button", name="승인 버전 2 만들기").click()
    now = panel(page, "승인 버전 2")
    expect(now.get_by_role("checkbox")).not_to_be_checked()  # 정책을 확인했다는 표시는 새 승인으로 넘어가지 않는다
    fresh = re.search(r"\b[0-9a-f]{32}\b", now.inner_text()).group(0)
    assert fresh != token
    shop.put(fresh)
    with shop:
        now.get_by_role("checkbox").check()
        now.get_by_role("button", name="외부 확인 시작").click()
        expect(runs).to_contain_text("확인 중")
        assert page.problems == []
        page.route(re.compile(r"/site$"), lambda r: r.abort(), times=1)  # 진행 조회가 한 번 끊겨도 화면이 남고 이어서 조회한다
        expect(page.get_by_role("alert").first).to_be_visible(timeout=10_000)
        expect(now).to_be_visible()
        page.problems.clear()
        expect(runs).to_contain_text("끝남", timeout=60_000)
        assert [x["method"] for x in shop.seen()] == ["GET"] * 6
    expect(runs).to_contain_text("누구나 읽을 수 있음(내용은 저장하지 않음)")
    shot(page, "live-3-result")

    nav(page, "3티어 비교")
    expect(panel(page, "db")).to_contain_text("선언(Compose)에는 3306 포트를 열지 않는데 외부에서 연결됩니다")
    expect(cell(page, "web", "외부에서 본 것")).to_contain_text("/.env 공개 여부")
    expect(cell(page, "app", "서버에서 본 것")).to_contain_text("목표 이미지를 정한 검토 범위가 없어")
    expect(page.locator(".hn-main")).to_contain_text("인터넷에서 보이는 모습과 다를 수 있습니다")
    assert "안전" not in page.locator(".hn-main").inner_text()
    pid = re.search(r"p=([\w-]+)", page.url).group(1)
    for theme in ("light", "dark"):
        page.evaluate("t => HN.setTheme(t)", theme)
        for w, h in SIZES:
            page.set_viewport_size({"width": w, "height": h})
            for v in ("tiers", "site", "hosts"):
                page.goto(f"{site.url}/#/{v}?p={pid}")
                expect(page.locator(".hn-main .hn-h1")).to_be_visible()
                expect(page.get_by_text("읽는 중")).to_have_count(0)
                over = page.evaluate("Math.max(document.documentElement.scrollWidth - innerWidth, (m => m.scrollWidth - m.clientWidth)(document.querySelector('.hn-main')))")
                assert over <= 0, f"{v} {w}px {theme}: 가로로 {over}px 넘침"
                shot(page, f"live-{theme}-{w}-{v}")
    page.set_viewport_size({"width": 1440, "height": 900})

    nav(page, "사이트 외부 확인")
    now = panel(page, "승인 버전 2")
    now.get_by_role("button", name="승인 취소").click()
    expect(now).to_contain_text("승인을 취소함")
    expect(now.get_by_role("button", name="외부 확인 시작")).to_have_count(0)
    page.reload()
    expect(panel(page, "외부 확인 기록")).to_contain_text("끝남")  # 다시 열어도 기록은 남는다
    assert page.problems == []
    assert ENV_FILE.split("=")[1].split()[0] not in json.dumps(page.content())

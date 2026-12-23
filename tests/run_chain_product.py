"""3.3 시험을 제품의 판정 함수로 실행한다: fixtures/chain/run_chain.py가 가져오는 reference_judge 자리에 prism.judge를 끼운다.
사용법: python tests/run_chain_product.py <gitleaks 경로>   기대값(expected_chain.json)은 고치지 않는다."""
import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import prism.judge  # noqa: E402

sys.modules["reference_judge"] = prism.judge
chain = ROOT / "tests/fixtures/chain/run_chain.py"
sys.argv = [str(chain), *sys.argv[1:]]
runpy.run_path(str(chain), run_name="__main__")

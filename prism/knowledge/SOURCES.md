# 자료 출처와 이용 조건

2026년 12월 23일에 확인한 내용입니다. 해설 글은 원문을 읽고 새로 쓴 것이며 원문을 옮겨 오지 않았습니다. 카드마다 `sources`에 읽은 원문의 주소가 있습니다.

## 공식 기록에서 옮긴 값

| 자료 | 받은 곳과 시점 | 이용 조건 | 우리가 쓴 것 |
|---|---|---|---|
| CISA KEV(실제 공격에 쓰인 취약점 목록) | cisa.gov와 github.com/cisagov/kev-data, 목록 버전 2026.12.23(1,867개) | CC0 1.0. 자유롭게 쓸 수 있음. CISA 로고와 DHS 문장은 쓰지 않고, 보증받은 것처럼 보이지 않게 함 | 기본 카드 전체(제품, 설명, 올라온 날, 기한, 조치, 링크), 해설 카드의 KEV 표시. 영어 설명에 공격 문자열이 들어 있던 2개(CVE-2019-9082, CVE-2024-0769)는 그 부분을 가림 |
| CVE List V5 | github.com/CVEProject/cvelistV5, 2026-12-23 | CVE 이용 약관. 복사본에 MITRE의 저작권 표시와 아래 허가문을 함께 넣어야 함 | 공개일, CVSS, CWE, 영향받는 버전 |
| NVD(미국 NIST) | 거울 저장소 github.com/fkie-cad/nvd-json-data-feeds, 2026-12-23 | 미국 정부 자료. NVD API를 쓰는 제품은 아래 문구를 넣어야 함. 고친 내용을 NVD의 것으로 적지 않음 | NVD에 실린 CVSS와 벡터, 공개일, CWE |
| MITRE CWE | 영어 이름은 PyPI의 cwe2 꾸러미(CWE 4.14)에서 옮김 | 연구, 개발, 상업 목적으로 무료. 복사본에 MITRE의 저작권 표시와 허가 내용을 함께 넣어야 함 | 약점 번호와 영어 이름. 한국어 이름과 설명은 새로 씀 |
| MITRE ATT&CK | github.com/mitre-attack/attack-stix-data, 2026-11-05 | 저작권 표시와 허가문을 함께 넣으면 상업적으로도 쓸 수 있음 | 어떤 조직이 어떤 취약점을 썼는지 |
| GitHub Advisory Database | github.com/github/advisory-database | CC BY 4.0. 출처 표시 | 일부 카드의 영향 버전 확인 |

처음 만들 때는 NVD에 직접 접속할 수 없어 거울 저장소를 썼습니다. 2026-12-25에 더한 카드 4개는 NVD API에서 바로 받아 대조했습니다. `tools/update.py`는 NVD API를 먼저 쓰고, 안 되면 거울 저장소를 씁니다.

## 화면에 꼭 넣을 문구

`index.json`의 `credits`에도 같은 문구가 있습니다.

> This product uses the NVD API but is not endorsed or certified by the NVD.

> CVE Usage: MITRE hereby grants you a perpetual, worldwide, non-exclusive, no-charge, royalty-free, irrevocable copyright license to reproduce, prepare derivative works of, publicly display, publicly perform, sublicense, and distribute Common Vulnerabilities and Exposures (CVE™). Any copy you make for such purposes is authorized provided that you reproduce MITRE's copyright designation and this license in any such copy.

> © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.

> CWE is a trademark of The MITRE Corporation. Copyright © 2006-2026, The MITRE Corporation. MITRE grants a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes; copies must reproduce this copyright designation and license.

## 한국어 요약

기본 카드의 한국어 한 줄 요약은 CISA의 영어 설명을 보고 AI(Claude)가 짧게 옮긴 것입니다. 원문에 없는 내용은 넣지 않았고, "로그인 없이"나 "원격" 같은 말이 원문에도 있는지는 스크립트로 모두 대조했습니다. 사람이 하나씩 읽어 확인한 것은 아니므로 화면에 영어 원문을 함께 보여 줍니다. 요약이 짧아 원문의 세부 조건이 빠질 수 있습니다.

## 코드

SAC Prism의 라이선스는 Apache-2.0입니다. 카드에 든 코드는 두 가지입니다.

- `kind: principle`(71개)은 모두 새로 쓴 예시입니다. 우리 코드이고 Apache-2.0입니다. 이 가운데 14개는 v0.5.0까지 GPL, LGPL, SSPL이나 공개되지 않은 제품의 수정 내용을 줄여 적었던 것입니다. v0.6.0에서 이름과 흐름을 새로 지은 예시로 바꾸고, 카드에 "원래 수정 내용은 링크에서 보세요"라고 적었습니다: `cgroup-escape`, `copy-fail`, `dirty-cow`, `dirty-frag`, `dirty-pipe`, `spectre`(리눅스 커널, GPL-2.0), `drupalgeddon`(Drupal, GPL-2.0 이후), `wp2shell`(WordPress, GPL-2.0 이후), `mysql-memcmp`(MySQL, GPL-2.0), `hfs-random`(HFS, GPL-3.0), `libssh-auth`(libssh, LGPL-2.1), `mongobleed`(MongoDB, SSPL-1.0), `goto-fail`(애플, APSL), `proxylogon`(마이크로소프트, 공개되지 않은 코드).
- `kind: patch`(23개)는 공개 저장소의 수정 내용을 이해에 필요한 만큼만 짧게 줄인 것입니다. **이 인용은 우리의 Apache-2.0에 들어 있지 않고, 아래 각 프로젝트의 라이선스를 따릅니다.** 카드의 `sources`에 수정 내용의 주소가 있고, 카드마다 어느 프로젝트의 무슨 라이선스인지 적었습니다. GPL처럼 전체에 같은 라이선스를 요구하는 것은 없습니다. 라이선스는 2026-12-26에 각 저장소의 LICENSE 파일에서 확인했습니다.

| 라이선스 | 카드 |
|---|---|
| Apache-2.0 | Apache ActiveMQ(`activemq-jolokia`), Apache httpd(`apache-traversal`), Erlang/OTP(`erlang-ssh`), GPUStack(`gpustack`), Kubernetes(`k8s-upgrade`), Spring Framework(`spring4shell`), Apache Struts(`struts-equifax`) |
| OpenSSL License와 SSLeay License | OpenSSL(`debian-openssl`), OpenSSL(`heartbleed`) |
| MIT | Gitea(`gitea-hook`), LiteLLM(`litellm-sqli`), Next.js(`nextjs-middleware`), Brotli(`node2shell`), React(`react2shell`) |
| BSD-3-Clause | wpa_supplicant(`krack`), libwebp(`libwebp`), Starlette(`starlette-host`) |
| BSD-2-Clause | nginx(`nginx2root`), nginx(`rapid-reset`) |
| PHP License 3.01 | PHP(`php-cgi-bestfit`) |
| BSD 계열 | OpenSSH(`regresshion`), OpenSSH(`sshhole`) |
| 퍼블릭 도메인 | SQLite(`sqlite-bigsleep`) |

## 원문 기사와 보고서

보안 회사, 제조사, 언론의 글은 저작권이 각자에게 있습니다. 사실만 참고해 새로 쓰고 주소로 연결했습니다. 문장을 길게 옮기거나 그림을 가져오지 않았습니다. 위키백과(CC BY-SA)도 사실 확인에만 썼습니다.

## 빠진 것과 한계

- 읽지 못한 원문은 근거로 쓰지 않았습니다. 확인하지 못한 내용은 카드의 `unverified`에 있습니다.
- 피해 규모는 원문이 쓰인 시점의 값입니다. 뒤에 늘었을 수 있습니다.
- 일부 원문은 웹 페이지의 요약을 거쳐 확인했습니다. 수업에서 숫자를 크게 다룰 때는 카드의 링크로 원문을 한 번 더 확인하는 것이 좋습니다.

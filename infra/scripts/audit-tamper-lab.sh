#!/usr/bin/env bash
# 시나리오 E: 감사 로그 위변조 탐지 실습 (실제 감사 파일은 그대로, 사본으로만).
#   ./infra/scripts/audit-tamper-lab.sh [transfer-api]
# 1) 사본 만들고 검사 → 정상 + 앵커 저장
# 2) 한 줄 수정 → 체인 손상 (Wazuh 100160)
# 3) 원래대로 복사 → 한 줄 수정 + 뒤 해시 전부 재계산 → 체인은 정상처럼 보이지만 앵커 불일치 (Wazuh 100162)
# 결과는 audit-verifier.json 에 target_id=lab-....json 으로 남는다 (실습 표시). 사본은 끝나면 지운다.
# 앵커 행은 지울 수 없으므로(추가만) 실행마다 사본 이름을 새로 정한다.
set -uo pipefail
source "$(dirname "$0")/compare/_compose.sh"
SRC=${1:-transfer-api}
LAB="lab-$(LC_ALL=C tr -dc 'a-z' </dev/urandom | head -c 8)"
TOOL="$PG_ROOT/infra/scripts/audit-tamper-lab.py"
VERIFY="$PG_ROOT/infra/scripts/audit-verify.py"
lab() { pg_compose exec -T -u 0 internal-api python - "$@" < "$TOOL"; }
verify() { pg_compose exec -T -u 0 -e AUDIT_FILES="$LAB" internal-api python - < "$VERIFY"; echo "  (종료 코드 $?)"; }
trap 'lab drop "$LAB" >/dev/null 2>&1 || true' EXIT

echo "== E-1 사본 만들고 검사 (정상 → 앵커 저장)"; lab copy "$SRC" "$LAB"; verify
echo; echo "== E-2 한 줄만 수정 (체인 손상 → 100160)"; lab edit "$LAB"; verify
echo; echo "== E-3 다시 복사 후, 한 줄 수정 + 뒤 해시 전부 재계산 (체인 정상처럼 보임 → 앵커 불일치 100162)"
lab copy "$SRC" "$LAB" >/dev/null; lab forge "$LAB"
echo "  [앵커 없이 체인만] — 2차 이전 방식"; pg_compose exec -T -u 0 -e AUDIT_FILES="$LAB" -e AUDIT_ANCHOR=0 internal-api python - < "$VERIFY"; echo "  (종료 코드 $?)"
echo "  [체인 + 앵커] — 2차 방식"; verify

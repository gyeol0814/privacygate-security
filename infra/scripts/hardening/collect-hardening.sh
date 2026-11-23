#!/usr/bin/env bash
# 2차 보강 공격 시험(A~F) 증거를 한 폴더로 모은다. enforce 상태에서 시나리오를 모두 실행한 뒤 실행한다.
#   ./infra/scripts/hardening/collect-hardening.sh <since 시각, 예 2026-11-30T14:00:00+0900>
#   SKIP_DE=1 ...   # D(mTLS 확인)·E(감사 로그 위조 실습)를 이미 따로 돌렸으면 다시 실행하지 않음
# 결과: privacygate/evidence/<시각>-hardening/  (Git 제외, 외부 공유 금지) → make-hardening-report.py 로 표 생성
set -euo pipefail
SINCE_RAW="${1:-}"
[ -n "$SINCE_RAW" ] || { echo "사용법: $0 <since 시각>" >&2; exit 1; }
source "$(dirname "$0")/../compare/_compose.sh"
HERE="$(cd "$(dirname "$0")" && pwd)"; CMP="$HERE/../compare"
SINCE="$(printf '%s' "$SINCE_RAW" | sed -E 's/([+-][0-9]{2})([0-9]{2})$/\1:\2/')"
OUT="$PG_ROOT/evidence/$(date +%Y%m%d-%H%M%S)-hardening"; mkdir -p "$OUT"
echo "$SINCE" > "$OUT/since.txt"
db() { pg_compose exec -T "$1" psql -U db_owner -d "$2" -v ON_ERROR_STOP=1 -q -c "$3"; }
csv() { db "$1" "$2" "COPY ($3) TO STDOUT WITH CSV HEADER" > "$OUT/$4" 2>/dev/null || echo "error,query failed" > "$OUT/$4"; }

echo "▶ 모드 확인"
for s in internal-api transfer-api external-api; do
  printf '%s GATE_MODE=%s\n' "$s" "$(pg_compose exec -T "$s" printenv GATE_MODE 2>/dev/null || echo '?')"
done > "$OUT/modes.txt"; cat "$OUT/modes.txt"
"$PG_ROOT/infra/scripts/funnel.sh" public >/dev/null 2>&1 && echo "internet_public=yes" >> "$OUT/modes.txt" || echo "internet_public=no" >> "$OUT/modes.txt"

echo "▶ 감사 로그 (DB·JSON)"
csv business-db matchmaking_business "SELECT ts,trace_id,actor,role,action,target_type,target_id,result,reason FROM audit_log WHERE ts >= '$SINCE' ORDER BY ts" audit-internal.csv
csv transfer-db matchmaking_transfer "SELECT ts,trace_id,actor,role,action,target_type,target_id,result,reason FROM audit_log WHERE ts >= '$SINCE' ORDER BY ts" audit-transfer.csv
pg_compose exec -T -u 0 internal-api python - "$SINCE" < "$CMP/filter_audit_json.py" > "$OUT/audit-json.jsonl" 2>/dev/null || echo "" > "$OUT/audit-json.jsonl"

echo "▶ 대응 기록 (보안 사건·잠금·조치·토큰·격리)"
csv business-db matchmaking_business "SELECT kind,severity,subject_code,subject_role,source,detail,trace_id,blocked,occurrences,auto_locked_until,status,first_seen_at,last_seen_at FROM security_incidents WHERE last_seen_at >= '$SINCE' ORDER BY first_seen_at" security-incidents.csv
csv business-db matchmaking_business "SELECT i.kind,i.subject_code,a.action,a.result,u.pseudo_id AS actor,a.created_at FROM incident_actions a JOIN security_incidents i USING (incident_id) JOIN users u ON u.user_id=a.actor_id WHERE a.created_at >= '$SINCE' ORDER BY a.created_at" incident-actions.csv
csv business-db matchmaking_business "SELECT u.pseudo_id,l.reason,l.locked_until,l.created_at FROM account_locks l LEFT JOIN users u ON u.user_id=l.user_id WHERE l.created_at >= '$SINCE'" account-locks.csv
csv transfer-db matchmaking_transfer "SELECT left(delivery_id::text,8) AS delivery,count(*) AS issued,count(used_at) AS used,count(revoked_at) AS revoked FROM download_tokens WHERE created_at >= '$SINCE' GROUP BY 1" download-tokens.csv
csv transfer-db matchmaking_transfer "SELECT left(file_id::text,8) AS file,export_banned,scan_reason FROM transfer_files WHERE scan_reason='integrity_quarantine' OR export_banned" transfer-quarantine.csv

if [ -z "${SKIP_DE:-}" ]; then
  echo "▶ D: mTLS 호출자 고정 확인"
  "$PG_ROOT/infra/scripts/mtls-check.sh" > "$OUT/scnD-mtls-check.txt" 2>&1 || true
  tail -1 "$OUT/scnD-mtls-check.txt"
  echo "▶ E: 감사 로그 위조 실습 (사본)"
  "$PG_ROOT/infra/scripts/audit-tamper-lab.sh" > "$OUT/scnE-audit-tamper.txt" 2>&1 || true
fi
echo "▶ 실제 감사 파일 체인 + 앵커 검사"
pg_compose exec -T -u 0 internal-api python - < "$PG_ROOT/infra/scripts/audit-verify.py" > "$OUT/audit-chain.txt" 2>&1 || true

echo "▶ Wazuh 경보"
if docker ps --format '{{.Names}}' | grep -q '^ieum-wazuh-wazuh.manager-1$'; then
  sleep 8
  docker exec -i ieum-wazuh-wazuh.manager-1 /var/ossec/framework/python/bin/python3 - "$SINCE" < "$CMP/filter_wazuh.py" > "$OUT/wazuh-alerts.jsonl" || echo '{"error":"wazuh 수집 실패"}' > "$OUT/wazuh-alerts.jsonl"
else
  echo '{"error":"Wazuh 미실행"}' > "$OUT/wazuh-alerts.jsonl"
fi

echo "▶ 브라우저 기록 (A·B·C·F)"
moved=0
for f in "$HOME"/Downloads/pg-evidence-scn*-enforce*.json "$HOME"/Downloads/pg-evidence-attack[12]-enforce*.json; do
  [ -e "$f" ] || continue; mv "$f" "$OUT/"; moved=$((moved+1))
done
echo "   옮긴 파일 ${moved}개"
echo "✔ 완료: $OUT"
echo "보고서: python3 infra/scripts/hardening/make-hardening-report.py $OUT"

#!/usr/bin/env bash
# 시나리오 C: 승인된 파일을 중계 저장소에서 변조 → 다운로드 차단·격리 → 복구.
#   ./infra/scripts/hardening/file-tamper.sh tamper    # 가장 최근 '승인' 제공 건의 승인 파일 끝에 1바이트 추가 (원본은 컨테이너 /tmp 에 백업)
#   ./infra/scripts/hardening/file-tamper.sh restore   # 백업으로 되돌림 (격리는 그대로 → 다운로드 계속 거부)
#   ./infra/scripts/hardening/file-tamper.sh release   # 복구: 저장소 해시 = 승인 해시인지 확인한 뒤에만 격리 해제
#   ./infra/scripts/hardening/file-tamper.sh status    # 대상 파일의 해시 일치·격리 상태
# 합성 데이터만 다룬다. 파일 내용·해시 전체는 출력하지 않는다 (앞 12자리만).
set -euo pipefail
source "$(dirname "$0")/../compare/_compose.sh"
CMD="${1:-status}"
sql() { pg_compose exec -T transfer-db psql -U db_owner -d matchmaking_transfer -At -v ON_ERROR_STOP=1 -c "$1"; }
# 가장 최근 승인(회수 안 됨) 제공 건의 승인 파일
FILE_ID=$(sql "SELECT a.approved_file_id FROM deliveries d JOIN approvals a ON a.approval_id=d.approval_id
               JOIN export_requests r ON r.request_id=a.request_id
               WHERE a.revoked_at IS NULL AND r.request_status='approved' ORDER BY d.created_at DESC LIMIT 1")
[ -n "$FILE_ID" ] || { echo "승인된 제공 건이 없습니다 (사전 준비 필요)"; exit 1; }
[[ "$FILE_ID" =~ ^[0-9a-f-]{36}$ ]] || { echo "파일 ID 형식 오류"; exit 1; }
DB_HASH=$(sql "SELECT file_hash FROM transfer_files WHERE file_id='$FILE_ID'")
in_transfer() { pg_compose exec -T -u 0 transfer-api sh -c "$1"; }
PATH_IN="/data/transfer-verified/$FILE_ID"; BACKUP="/tmp/pg-tamper-$FILE_ID.bak"
disk_hash() { in_transfer "sha256sum '$PATH_IN' | cut -c1-64"; }

case "$CMD" in
  tamper)
    in_transfer "[ -f '$BACKUP' ] || cp -p '$PATH_IN' '$BACKUP'; printf ' ' >> '$PATH_IN'"
    echo "변조함: 파일 ${FILE_ID:0:8}…  승인 해시 ${DB_HASH:0:12}…  저장소 해시 $(disk_hash | cut -c1-12)…"
    echo "→ 회원 탭에서 시나리오 C 코드(PHASE='tampered') 실행: 403 + 파일 격리 기대 (Wazuh 100120·100121)"
    ;;
  restore)
    in_transfer "[ -f '$BACKUP' ] && cp -p '$BACKUP' '$PATH_IN' && rm -f '$BACKUP'" || { echo "백업이 없습니다"; exit 1; }
    echo "되돌림: 저장소 해시 $(disk_hash | cut -c1-12)… (승인 해시 ${DB_HASH:0:12}…)"
    echo "→ 시나리오 C 코드(PHASE='restored') 실행: 격리가 유지되어 여전히 403 기대"
    ;;
  release)
    now=$(disk_hash)
    if [ "$now" != "$DB_HASH" ]; then echo "⛔ 저장소 해시가 승인 해시와 다릅니다 → 격리 유지 (원본을 다시 등록·승인해야 함)"; exit 1; fi
    sql "UPDATE transfer_files SET export_banned=false, scan_reason=NULL WHERE file_id='$FILE_ID' AND scan_reason='integrity_quarantine'" >/dev/null
    echo "복구: 해시 일치 확인 후 격리 해제 (${FILE_ID:0:8}…) → 시나리오 C 코드(PHASE='released') 실행: 200 기대"
    ;;
  status)
    st=$(sql "SELECT export_banned||' '||coalesce(scan_reason,'-') FROM transfer_files WHERE file_id='$FILE_ID'")
    now=$(disk_hash)
    echo "파일 ${FILE_ID:0:8}…  해시 $([ "$now" = "$DB_HASH" ] && echo 일치 || echo 불일치)  격리(export_banned/사유): $st"
    ;;
  *) sed -n '2,7p' "$0"; exit 1 ;;
esac

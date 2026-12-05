-- 2차 보강: 감사 로그 앵커 + 다운로드 토큰 오용 사후 대응 (새 DB 는 09-security-response.sql·10-audit-integrity.sql 에 포함)
-- 실행: docker compose exec -T business-db psql -U db_owner -d matchmaking_business -v ON_ERROR_STOP=1 < infra/db/business/upgrade/016-anchor-token-response.sql
BEGIN;
-- 다운로드 토큰 오용(재사용·위조·생략)을 보안 신호·사건 종류에 추가
ALTER TABLE security_signals DROP CONSTRAINT IF EXISTS security_signals_kind_check;
ALTER TABLE security_signals ADD CONSTRAINT security_signals_kind_check CHECK (kind IN ('role_denied', 'approval_mismatch', 'download_token_misuse'));
ALTER TABLE security_incidents DROP CONSTRAINT IF EXISTS security_incidents_kind_check;
ALTER TABLE security_incidents ADD CONSTRAINT security_incidents_kind_check CHECK (kind IN ('unauthorized_export', 'approval_mismatch', 'repeated_denials', 'download_token_misuse'));
-- 감사 로그 앵커 (해시 체인 외부 고정). 기존 DB 는 upgrade/016-anchor-token-response.sql
-- 해시 체인만으로는 '파일 한 줄을 고치고 그 뒤 해시를 전부 다시 계산'하면 체인이 다시 맞는다 (키 없는 해시라서).
-- audit-verify.sh 가 검사할 때마다 파일별 마지막 (seq, hash) 를 이 표에 남기고, 이전 앵커가 지금 파일의 같은 seq 줄과
-- 같은지 확인한다 → 재계산·잘라내기·통째 교체를 찾아낸다. 앵커는 추가만 된다 (DB 소유자도 수정·삭제·TRUNCATE 불가).
CREATE TABLE IF NOT EXISTS audit_anchors (
    id           bigserial PRIMARY KEY,
    file         text NOT NULL CHECK (file ~ '^[a-z-]{1,32}\.json$'),
    seq          bigint NOT NULL CHECK (seq > 0),
    hash         char(64) NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    anchored_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_anchors_file_idx ON audit_anchors (file, seq);
-- 정당한 초기화(로그 볼륨을 새로 만든 경우 등) 표시: 운영자가 db_owner 로만 넣는다 (앱 계정은 읽기만).
-- 이 시각 이전 앵커는 검사에서 뺀다. 표시 자체도 수정·삭제할 수 없어 '언제 누가 초기화했는지'가 남는다.
CREATE TABLE IF NOT EXISTS audit_anchor_resets (
    id        bigserial PRIMARY KEY,
    file      text NOT NULL CHECK (file ~ '^[a-z-]{1,32}\.json$'),
    reason    text NOT NULL CHECK (char_length(reason) BETWEEN 4 AND 200),
    reset_by  text NOT NULL DEFAULT current_user,
    reset_at  timestamptz NOT NULL DEFAULT now()
);
CREATE OR REPLACE FUNCTION audit_anchor_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION '% is append-only (%)', TG_TABLE_NAME, TG_OP;
END $$;
DROP TRIGGER IF EXISTS audit_anchors_no_change ON audit_anchors;
CREATE TRIGGER audit_anchors_no_change BEFORE UPDATE OR DELETE ON audit_anchors FOR EACH ROW EXECUTE FUNCTION audit_anchor_append_only();
DROP TRIGGER IF EXISTS audit_anchors_no_truncate ON audit_anchors;
CREATE TRIGGER audit_anchors_no_truncate BEFORE TRUNCATE ON audit_anchors FOR EACH STATEMENT EXECUTE FUNCTION audit_anchor_append_only();
DROP TRIGGER IF EXISTS audit_anchor_resets_no_change ON audit_anchor_resets;
CREATE TRIGGER audit_anchor_resets_no_change BEFORE UPDATE OR DELETE ON audit_anchor_resets FOR EACH ROW EXECUTE FUNCTION audit_anchor_append_only();
DROP TRIGGER IF EXISTS audit_anchor_resets_no_truncate ON audit_anchor_resets;
CREATE TRIGGER audit_anchor_resets_no_truncate BEFORE TRUNCATE ON audit_anchor_resets FOR EACH STATEMENT EXECUTE FUNCTION audit_anchor_append_only();
GRANT SELECT, INSERT ON audit_anchors TO app_user;
GRANT USAGE ON SEQUENCE audit_anchors_id_seq TO app_user;
GRANT SELECT ON audit_anchor_resets TO app_user;
COMMIT;

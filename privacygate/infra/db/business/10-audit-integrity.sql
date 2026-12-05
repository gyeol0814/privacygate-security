-- 감사 로그 위변조 방지 (기존 DB 는 upgrade/015-audit-integrity.sql)
-- 앱 계정은 원래 INSERT 만 가능하다. 여기에 더해 DB 소유자 계정으로도 수정·삭제·TRUNCATE 를 막는다.
-- 보관기간(기본 365일)이 지난 행만 purge_audit_log() 로 지울 수 있다 (운영자가 db_owner 로 실행, 앱에는 권한 없음).
CREATE OR REPLACE FUNCTION audit_log_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'DELETE' AND current_setting('privacygate.audit_purge', true) = 'on'
       AND OLD.ts < now() - make_interval(days => current_setting('privacygate.audit_retention_days', true)::int) THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only (%)', TG_OP;
END $$;
DROP TRIGGER IF EXISTS audit_log_no_update ON audit_log;
CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_append_only();
DROP TRIGGER IF EXISTS audit_log_no_truncate ON audit_log;
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION audit_log_append_only();

-- 보관기간 지난 감사 행 삭제: SELECT purge_audit_log(365);  (365일 미만은 거부)
CREATE OR REPLACE FUNCTION purge_audit_log(p_days int DEFAULT 365) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE n bigint;
BEGIN
    IF p_days < 365 THEN RAISE EXCEPTION 'retention must be >= 365 days'; END IF;
    PERFORM set_config('privacygate.audit_purge', 'on', true);
    PERFORM set_config('privacygate.audit_retention_days', p_days::text, true);
    DELETE FROM audit_log WHERE ts < now() - make_interval(days => p_days);
    GET DIAGNOSTICS n = ROW_COUNT;
    RETURN n;
END $$;
REVOKE ALL ON FUNCTION purge_audit_log(int) FROM PUBLIC;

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

"""감사 로그 해시 체인 검사. Compose 검증기와 수동 검사(audit-verify.sh)가 사용한다.

- /var/log/matchmaking/{internal-api,transfer-api,external-api}.json 의 체인을 검사한다 (수정·삭제·순서 변경·누락).
- 결과를 같은 폴더의 audit-verifier.json 에 한 줄로 남긴다 → Wazuh 규칙 100160(체인 손상)·100161(파일 없음/수집 중단 의심)·
  100162(앵커 불일치 = 체인을 통째로 다시 계산한 위조·잘라내기).
- 앵커: 예전 검사 때 DB audit_anchors(추가만 가능)에 남긴 (seq, hash) 가 지금 파일과 같은지 보고, 정상이면 새 앵커를 남긴다.
  AUDIT_ANCHOR=0 이면 앵커를 쓰지 않는다. 정당한 초기화는 db_owner 로 audit_anchor_resets 에 한 줄 넣는다 (docs 참고).
- 회원 정보는 다루지 않는다 (줄 번호·일련번호·문제 종류만 출력).
"""
import fcntl
import json
import os
import re
import shutil
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

from privacygate.audit import POLICY_VERSION, anchor_problems, latest_point, verify_chain

DIR = os.environ.get("AUDIT_DIR", "/var/log/matchmaking")
RESULT_PATH = os.path.join(DIR, "audit-verifier.json")
# 검사 대상 (기본 세 서비스). 시나리오 E 실습은 AUDIT_FILES=lab-xxxx 로 사본만 검사한다 (사본은 Wazuh 수집 대상 아님)
SERVICES = tuple(n for n in os.environ.get("AUDIT_FILES", "internal-api,transfer-api,external-api").split(",")
                 if re.fullmatch(r"[a-z-]{1,26}", n))
IDLE_HOURS = float(os.environ.get("AUDIT_IDLE_HOURS", "0"))   # 0 이면 수집 중단(오래 기록 없음) 검사 안 함
USE_ANCHOR = os.environ.get("AUDIT_ANCHOR", "1") != "0" and bool(os.environ.get("DATABASE_URL"))


class Anchors:
    """DB audit_anchors 읽기·추가 (app_user: SELECT·INSERT 만, 수정·삭제는 트리거가 막음)."""

    def __init__(self):
        import psycopg
        self.conn = psycopg.connect(os.environ["DATABASE_URL"], autocommit=True)

    def load(self, file):
        return self.conn.execute(
            """SELECT seq, hash FROM audit_anchors a WHERE file = %s
                 AND anchored_at > COALESCE((SELECT max(reset_at) FROM audit_anchor_resets r WHERE r.file = a.file),
                                            '-infinity') ORDER BY seq""", (file,)).fetchall()

    def add(self, file, seq, digest):
        self.conn.execute("INSERT INTO audit_anchors (file, seq, hash) VALUES (%s, %s, %s)", (file, seq, digest))


def adopt_legacy_result():
    # 수동 검사가 root 로 만든 결과 파일의 내용을 보존하며 서비스 계정으로 이어 쓴다.
    if not os.path.isfile(RESULT_PATH) or os.access(RESULT_PATH, os.W_OK):
        return
    with open(RESULT_PATH, "rb") as previous:
        with tempfile.NamedTemporaryFile(dir=DIR, delete=False) as replacement:
            try:
                shutil.copyfileobj(previous, replacement)
                os.fchmod(replacement.fileno(), 0o640)
                replacement.close()
                os.replace(replacement.name, RESULT_PATH)
            finally:
                if os.path.exists(replacement.name):
                    os.unlink(replacement.name)


def emit(result, reason, target, detail=""):
    event = {"ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "service": "audit-verifier",
             "trace_id": uuid.uuid4().hex, "actor": "system", "role": None, "action": "audit.chain_verify",
             "target_type": "audit_file", "target_id": target, "result": result, "reason": reason,
             "policy_version": POLICY_VERSION}
    if detail:
        event["detail"] = detail[:120]
    # 내부·외부 검증기와 수동 검사가 공유하는 결과 파일의 교체/추가를 직렬화한다.
    directory = os.open(DIR, os.O_RDONLY)
    try:
        fcntl.flock(directory, fcntl.LOCK_EX)
        adopt_legacy_result()
        fd = os.open(RESULT_PATH, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")
    finally:
        os.close(directory)


bad = 0
anchors = None
if USE_ANCHOR:
    try:
        anchors = Anchors()
    except Exception as exc:  # DB 장애: 체인 검사는 계속하고 앵커만 건너뛴다 (결과에 남김)
        print(f"[앵커] DB 연결 실패 — 체인만 검사 ({type(exc).__name__})")
        emit("error", "audit_anchor_unavailable", "audit_anchors", type(exc).__name__)
        bad += 1
for svc in SERVICES:
    path = os.path.join(DIR, svc + ".json")
    if not os.path.exists(path):
        print(f"[없음] {svc}.json")
        emit("error", "audit_file_missing", svc + ".json")
        bad += 1
        continue
    with open(path, encoding="utf-8", errors="replace") as f:
        lines = f.readlines()
    problems = verify_chain(lines)
    chained = sum(1 for ln in lines if '"hash"' in ln)
    stale = ""
    if IDLE_HOURS and lines:
        try:
            last = datetime.fromisoformat(json.loads(lines[-1])["ts"])
            if datetime.now(timezone.utc) - last > timedelta(hours=IDLE_HOURS):
                stale = f"마지막 기록 {last.isoformat()}"
        except Exception:
            pass
    old_anchors = anchors.load(svc + ".json") if anchors else []
    moved = anchor_problems(lines, old_anchors)
    if moved:
        bad += 1
        print(f"[앵커 불일치] {svc}.json — {len(moved)}건 (체인 {'손상' if problems else '정상처럼 보임 → 재계산 위조 의심'})")
        for p in moved[:10]:
            print("   -", p)
        emit("error", "audit_anchor_mismatch", svc + ".json", f"{len(moved)} anchors; first: {moved[0]}")
    if problems:
        bad += 1
        print(f"[손상] {svc}.json — {len(problems)}건")
        for p in problems[:10]:
            print("   -", p)
        emit("error", "audit_chain_broken", svc + ".json", f"{len(problems)} problems; first: {problems[0]}")
    elif stale:
        bad += 1
        print(f"[중단 의심] {svc}.json — {stale}")
        emit("error", "audit_collection_stale", svc + ".json", stale)
    elif not moved:
        note = ""
        point = latest_point(lines)
        if anchors and point and (not old_anchors or point[0] > int(old_anchors[-1][0])):
            anchors.add(svc + ".json", point[0], point[1])
            note = f", 앵커 seq {point[0]} 저장 (이전 앵커 {len(old_anchors)}개 일치)"
        elif anchors:
            note = f", 이전 앵커 {len(old_anchors)}개 일치"
        print(f"[정상] {svc}.json — 전체 {len(lines)}줄, 체인 {chained}줄{note}")
        emit("allow", "audit_chain_ok", svc + ".json")
sys.exit(1 if bad else 0)

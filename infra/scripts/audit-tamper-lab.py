"""시나리오 E 실습용 감사 로그 위조 도구 (internal-api 컨테이너 안에서 root 로 실행). audit-tamper-lab.sh 가 부른다.
실제 감사 파일은 건드리지 않는다: 사본(/var/log/matchmaking/<lab>.json, Wazuh 수집 대상 아님)만 고친다.
  copy  <src> <lab>   : 서비스 감사 파일을 사본으로 복사 (최근 200줄만, 체인은 그 구간 그대로)
  edit  <lab>         : 가운데 한 줄의 reason 을 바꾼다 (해시는 그대로 → 체인 손상)
  forge <lab>         : 가운데 한 줄을 바꾸고 그 뒤 해시를 전부 다시 계산 (체인은 정상처럼 보임)
  drop  <lab>         : 사본 삭제
회원 정보는 출력하지 않는다 (seq 만)."""
import json
import os
import sys

from privacygate.audit import chain_hash

DIR = os.environ.get("AUDIT_DIR", "/var/log/matchmaking")
cmd, args = sys.argv[1], sys.argv[2:]


def path(name):
    return os.path.join(DIR, name + ".json")


def load(name):
    with open(path(name), encoding="utf-8") as f:
        return [json.loads(ln) for ln in f if ln.strip()]


def save(name, events):
    fd = os.open(path(name), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        for e in events:
            f.write(json.dumps(e, ensure_ascii=False, separators=(",", ":")) + "\n")


if cmd == "copy":
    src, lab = args
    with open(path(src), encoding="utf-8") as f:
        lines = [ln for ln in f if ln.strip() and '"hash"' in ln][-200:]
    save(lab, [json.loads(ln) for ln in lines])
    print(f"사본 {lab}.json: {len(lines)}줄 (원본 {src}.json 은 그대로)")
elif cmd in ("edit", "forge"):
    (lab,) = args
    events = load(lab)
    i = len(events) // 2
    events[i]["reason"] = "lab_tampered"
    if cmd == "forge":
        prev = events[i]["prev_hash"]
        for e in events[i:]:
            e["prev_hash"] = prev
            e["hash"] = chain_hash(prev, e)
            prev = e["hash"]
    save(lab, events)
    print(f"seq {events[i].get('seq')} 줄 수정" + (" + 이후 해시 전부 재계산" if cmd == "forge" else " (해시는 그대로)"))
elif cmd == "drop":
    os.remove(path(args[0]))

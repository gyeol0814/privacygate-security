"""서비스 간 mTLS·호출자 고정 확인 (서비스 컨테이너 안에서 실행). mtls-check.sh 가 부른다.
인자: JSON 목록 [{"label","url","method","cert","key","expect"}]
  cert/key 가 "own" 이면 이 컨테이너의 MTLS_CERT_FILE/KEY_FILE, "" 이면 인증서 없이, 그 밖에는 파일 경로.
  expect: pass(연결되고 호출자 검사 통과 — 토큰이 없으니 401 이 정상) | peer(호출자 고정 403) | tls(핸드셰이크 차단) | down(연결 불가)
인증서 내용·키·응답 본문은 출력하지 않는다."""
import json
import os
import ssl
import sys

import httpx

DENY_MESSAGE = "허용되지 않은 서비스 연결입니다."
plan = json.loads(sys.argv[1])
ca = os.getenv("MTLS_CA_FILE")
if not ca:
    print("mTLS 꺼짐 (MTLS_* 환경 변수 없음) — compose.mtls.yaml 을 composeArgs 에 넣었는지 확인")
    sys.exit(1)


def context(cert, key):
    ctx = ssl.create_default_context(cafile=ca)
    if cert == "own":
        cert, key = os.environ["MTLS_CERT_FILE"], os.environ["MTLS_KEY_FILE"]
    if cert:
        ctx.load_cert_chain(cert, key)
    return ctx


def outcome(item):
    try:
        verify = context(item.get("cert", ""), item.get("key", "")) if item["url"].startswith("https") else False
        r = httpx.request(item.get("method", "GET"), item["url"], timeout=5, verify=verify,
                          json={} if item.get("method") == "POST" else None)
    except (httpx.ConnectError, httpx.ReadError, httpx.RemoteProtocolError, ssl.SSLError) as exc:
        text = str(exc).lower()
        if any(w in text for w in ("name", "resolve", "unreachable", "refused", "nodename")):
            return "down", type(exc).__name__
        return "tls", type(exc).__name__
    except httpx.HTTPError as exc:
        return "tls", type(exc).__name__
    if r.status_code == 403 and r.headers.get("content-type", "").startswith("application/json"):
        try:
            if r.json()["error"]["message"] == DENY_MESSAGE:
                return "peer", "HTTP 403"
        except (ValueError, KeyError, TypeError):
            pass
    return "pass", f"HTTP {r.status_code}"


NAMES = {"pass": "통과(다음 단계: 토큰 검사)", "peer": "차단(호출자 고정 403)", "tls": "차단(TLS 핸드셰이크)",
         "down": "도달 불가(망 분리)"}
bad = 0
for item in plan:
    got, detail = outcome(item)
    ok = got == item["expect"] or (item["expect"] == "tls" and got == "down")
    bad += not ok
    print(f"  {'OK ' if ok else 'NG '} {item['label']}: {NAMES[got]} [{detail}]"
          + ("" if ok else f"  ← 기대: {NAMES[item['expect']]}"))
sys.exit(1 if bad else 0)

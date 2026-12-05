"""mTLS 호출자 고정 (서버 쪽).

TLS 단계: uvicorn --ssl-ca-certs 에 '이 서버에 들어올 수 있는 호출자만 서명한 클라이언트 CA' 를 준다
(mtls-certs.sh: client-ca-internal-api / client-ca-transfer-api). 다른 CA·서버 인증서·인증서 없음은 핸드셰이크에서 끊긴다.

앱 단계: 같은 클라이언트 CA 안에도 호출자가 둘 있다 (transfer-api ← internal-api·external-api,
internal-api ← internal-web·transfer-api). uvicorn 은 상대 인증서를 ASGI 로 넘기지 않으므로
연결이 맺어질 때(connection_made) 상대 인증서의 CN 을 읽어 scope["extensions"]["tls"]["peer_cn"] 에 넣고,
PeerGuard 가 '이 CN 은 이 경로만' 표(POLICIES)로 검사한다. 표에 없으면 거부 (기본 거부).

실행: uvicorn 대신 `python -m privacygate.mtls_server <uvicorn 인자...>` (install() 후 uvicorn 실행).
MTLS_PEER_POLICY=<서비스 이름> 이 있을 때만 PeerGuard 가 검사한다 (mTLS 를 끈 평소 실행에는 영향 없음).
서비스 토큰(Keycloak client credentials, azp) 검사는 그대로 이어진다 → 인증서 + 토큰 두 겹.
"""
import json
import os
import sys
import uuid

from .errors import ErrorCode, error_body

PEER_KEY = "peer_cn"
ANY = "*"
DENY_REASON = "mtls_peer_not_allowed"
DENY_MESSAGE = "허용되지 않은 서비스 연결입니다."

# 서버별 (경로 접두사, 허용 CN) — 위에서부터 처음 맞는 줄로 판단. 마지막 "" 줄이 나머지 전부.
POLICIES: dict[str, list[tuple[str, frozenset | str]]] = {
    # internal-api: /api/internal/* 은 transfer-api(회원 요청 중계)만, 나머지는 internal-web(직원 화면)만.
    #   증빙 제출(POST /api/evidence-files)은 transfer-api 가, 증빙 목록(GET)은 internal-web 이 부른다.
    "internal-api": [
        ("/health", ANY),
        ("/api/internal/", frozenset({"transfer-api"})),
        ("/api/evidence-files", frozenset({"transfer-api", "internal-web"})),
        ("", frozenset({"internal-web"})),
    ],
    # transfer-api: /api/internal/* 은 external-api(회원 화면 BFF)만, 나머지(반출·승인·매칭 관리)는 internal-api 만.
    "transfer-api": [
        ("/health", ANY),
        ("/api/internal/", frozenset({"external-api"})),
        ("", frozenset({"internal-api"})),
    ],
}


def peer_cn_from_ssl(ssl_object) -> str | None:
    if ssl_object is None:
        return None
    try:
        cert = ssl_object.getpeercert() or {}
    except ValueError:  # 핸드셰이크 전
        return None
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return value
    return None


def peer_cn(scope) -> str | None:
    return ((scope.get("extensions") or {}).get("tls") or {}).get(PEER_KEY)


def allowed(service: str, cn: str | None, path: str) -> bool:
    rules = POLICIES.get(service)
    if rules is None:
        return False
    for prefix, who in rules:
        if path.startswith(prefix):
            return who == ANY or (cn is not None and cn in who)
    return False


def _wrap(app, cn):
    async def with_peer(scope, receive, send):
        if scope.get("type") in ("http", "websocket"):
            ext = scope.get("extensions")
            if ext is None:
                ext = scope["extensions"] = {}
            ext["tls"] = {**(ext.get("tls") or {}), PEER_KEY: cn}
        return await app(scope, receive, send)
    return with_peer


def _patch(cls) -> None:
    if getattr(cls, "_privacygate_peer", False):
        return
    original = cls.connection_made

    def connection_made(self, transport):
        original(self, transport)
        self.app = _wrap(self.app, peer_cn_from_ssl(transport.get_extra_info("ssl_object")))

    cls.connection_made = connection_made
    cls._privacygate_peer = True


def install() -> None:
    """uvicorn HTTP 프로토콜(h11·httptools)이 연결마다 상대 인증서 CN 을 요청 scope 에 넣게 한다."""
    from uvicorn.protocols.http.h11_impl import H11Protocol
    _patch(H11Protocol)
    try:
        from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol
    except ImportError:  # httptools 미설치
        return
    _patch(HttpToolsProtocol)


class PeerGuard:
    """ASGI 미들웨어. MTLS_PEER_POLICY(또는 service 인자)가 있을 때만 검사한다.
    on_deny(trace_id, cn, method, path): 감사 기록 훅 (실패해도 거부는 그대로)."""

    def __init__(self, app, service: str | None = None, on_deny=None):
        self.app = app
        self.service = service if service is not None else os.getenv("MTLS_PEER_POLICY", "")
        if self.service and self.service not in POLICIES:
            raise RuntimeError(f"MTLS_PEER_POLICY 값 오류: {self.service}")
        self.on_deny = on_deny

    async def __call__(self, scope, receive, send):
        if not self.service or scope.get("type") != "http":
            return await self.app(scope, receive, send)
        cn, path = peer_cn(scope), scope.get("path", "")
        if allowed(self.service, cn, path):
            return await self.app(scope, receive, send)
        trace = uuid.uuid4().hex
        if self.on_deny is not None:
            try:
                self.on_deny(trace, cn, scope.get("method", "-"), path)
            except Exception:  # 감사 장애가 차단 결정을 바꾸지 않게 한다
                pass
        body = json.dumps(error_body(ErrorCode.ACCESS_DENIED, trace, DENY_MESSAGE), ensure_ascii=False).encode()
        await send({"type": "http.response.start", "status": 403,
                    "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store"),
                                (b"x-trace-id", trace.encode())]})
        await send({"type": "http.response.body", "body": body})


def audit_hook(writer):
    """privacygate.audit.AuditWriter 로 거부를 남기는 on_deny. 경로 대신 앞부분만 남겨 ID 가 길게 들어가지 않게 한다."""
    def on_deny(trace, cn, method, path):
        parts = path.split("/")
        action = f"{method} " + "/".join(parts[:4])[:100]
        writer.record(trace_id=trace, action=action, result="deny",
                      actor=f"svc:{cn}" if cn else "svc:-", target_type="mtls_peer",
                      target_id=(cn or "none")[:64], reason=DENY_REASON)
    return on_deny


def main() -> None:
    install()
    from uvicorn.main import main as uvicorn_main
    sys.argv[0] = "uvicorn"
    uvicorn_main()


if __name__ == "__main__":
    main()

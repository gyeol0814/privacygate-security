"""서비스 간 mTLS·호출자 고정 시험 (mtls-certs.sh 로 만든 실제 인증서 + 실제 uvicorn TLS 서버).

- TLS 단계: 서버마다 자기 클라이언트 CA 만 믿는다 → 다른 서비스의 유효한 인증서·서버 인증서·다른 CA·인증서 없음은 핸드셰이크 차단
- 서버 이름: SAN 이 서비스 이름뿐 → 다른 이름(localhost 등)으로는 서버 검증 실패 (서버 위장 방지)
- 앱 단계: 같은 CA 의 두 호출자를 인증서 CN 으로 경로별 분리 (PeerGuard) → 어긋나면 403 + 감사 훅
openssl·uvicorn 이 없으면 건너뛴다."""
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

try:
    import uvicorn  # noqa: F401
except ImportError:  # pragma: no cover
    uvicorn = None


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipIf(shutil.which("openssl") is None or uvicorn is None, "openssl·uvicorn 필요")
class CallerPinning(unittest.TestCase):
    servers: list = []

    @classmethod
    def setUpClass(cls):
        from privacygate import mtls_server
        mtls_server.install()
        cls.tmp = Path(tempfile.mkdtemp())
        (cls.tmp / "infra/scripts").mkdir(parents=True)
        shutil.copy(ROOT / "infra/scripts/mtls-certs.sh", cls.tmp / "infra/scripts/")
        subprocess.run(["bash", str(cls.tmp / "infra/scripts/mtls-certs.sh")], check=True, capture_output=True)
        cls.d = cls.tmp / "infra/secrets/mtls"
        cls.denied = []
        cls.ports = {name: cls._serve(name) for name in ("internal-api", "transfer-api")}

    @classmethod
    def _serve(cls, name):
        import uvicorn
        from privacygate import mtls_server

        async def app(scope, receive, send):
            if scope["type"] == "lifespan":
                while True:
                    msg = await receive()
                    await send({"type": msg["type"] + ".complete"})
                    if msg["type"] == "lifespan.shutdown":
                        return
            body = (mtls_server.peer_cn(scope) or "-").encode()
            await send({"type": "http.response.start", "status": 200,
                        "headers": [(b"content-length", str(len(body)).encode())]})
            await send({"type": "http.response.body", "body": body})

        guarded = mtls_server.PeerGuard(app, service=name, on_deny=lambda *a: cls.denied.append(a))
        port = _free_port()
        config = uvicorn.Config(guarded, host="127.0.0.1", port=port, loop="asyncio", http="h11", lifespan="on",
                                log_level="critical", ssl_certfile=str(cls.d / f"{name}.server.pem"),
                                ssl_keyfile=str(cls.d / f"{name}.server.key"),
                                ssl_ca_certs=str(cls.d / f"client-ca-{name}.pem"), ssl_cert_reqs=ssl.CERT_REQUIRED)
        server = uvicorn.Server(config)
        threading.Thread(target=server.run, daemon=True).start()
        for _ in range(100):
            if server.started:
                break
            time.sleep(0.05)
        cls.servers.append(server)
        return port

    @classmethod
    def tearDownClass(cls):
        for s in cls.servers:
            s.should_exit = True
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def call(self, server, path="/health", cert=None, key=None, ca="server-ca", hostname=None):
        """(상태 코드, 본문) 또는 ("tls", 오류 이름)."""
        ctx = ssl.create_default_context(cafile=str(self.d / f"{ca}.pem") if ca else None)
        if cert:
            ctx.load_cert_chain(cert, key)
        try:
            with socket.create_connection(("127.0.0.1", self.ports[server]), timeout=5) as raw:
                with ctx.wrap_socket(raw, server_hostname=hostname or server) as tls:
                    tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {server}\r\nConnection: close\r\n\r\n".encode())
                    data = b""
                    while chunk := tls.recv(4096):
                        data += chunk
        except (ssl.SSLError, ConnectionError, socket.timeout) as exc:
            return "tls", type(exc).__name__
        if not data:   # TLS1.3: 클라이언트 인증서 거부가 첫 읽기에서 연결 종료로 보일 수 있다
            return "tls", "closed"
        head, _, body = data.partition(b"\r\n\r\n")
        return int(head.split()[1]), body.decode()

    def cert(self, name):
        return str(self.d / f"{name}.pem"), str(self.d / f"{name}.key")

    # ── TLS 단계 ──
    def test_legit_callers_connect_and_cn_reaches_app(self):
        c, k = self.cert("external-api.client")
        self.assertEqual(self.call("transfer-api", "/api/internal/delivery-queries", c, k), (200, "external-api"))
        c, k = self.cert("internal-api.client")
        self.assertEqual(self.call("transfer-api", "/api/export-requests", c, k), (200, "internal-api"))
        c, k = self.cert("transfer-api.client")
        self.assertEqual(self.call("internal-api", "/api/internal/security-events", c, k), (200, "transfer-api"))
        c, k = self.cert("internal-web.client")
        self.assertEqual(self.call("internal-api", "/api/members", c, k), (200, "internal-web"))

    def test_other_service_valid_cert_rejected_at_handshake(self):
        # external-api 의 유효한 인증서로 internal-api 에 위장 접속 → 신뢰하는 CA 가 달라 핸드셰이크 차단
        c, k = self.cert("external-api.client")
        self.assertEqual(self.call("internal-api", "/health", c, k)[0], "tls")
        # internal-web 인증서로 transfer-api 접속 → 차단
        c, k = self.cert("internal-web.client")
        self.assertEqual(self.call("transfer-api", "/health", c, k)[0], "tls")

    def test_server_cert_as_client_rejected(self):
        c, k = self.cert("transfer-api.server")
        self.assertEqual(self.call("internal-api", "/health", c, k)[0], "tls")

    def test_no_cert_and_foreign_ca_rejected(self):
        self.assertEqual(self.call("internal-api")[0], "tls")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=transfer-api", "-keyout", str(self.tmp / "rogue.key"),
                        "-out", str(self.tmp / "rogue.pem")], check=True, capture_output=True)
        self.assertEqual(self.call("internal-api", "/health", str(self.tmp / "rogue.pem"), str(self.tmp / "rogue.key"))[0], "tls")

    def test_server_identity_pinned_by_name(self):
        c, k = self.cert("internal-api.client")
        # 서버 인증서 SAN 은 서비스 이름뿐: localhost·다른 서비스 이름으로는 서버 검증 실패
        self.assertEqual(self.call("transfer-api", "/health", c, k, hostname="localhost")[0], "tls")
        self.assertEqual(self.call("transfer-api", "/health", c, k, hostname="internal-api")[0], "tls")
        # 클라이언트가 server-ca 를 믿지 않으면(시스템 CA 만) 연결 안 함
        self.assertEqual(self.call("transfer-api", "/health", c, k, ca=None)[0], "tls")

    # ── 앱 단계 (같은 CA 의 다른 호출자) ──
    def test_same_ca_wrong_caller_gets_403_and_audit(self):
        before = len(self.denied)
        c, k = self.cert("internal-api.client")
        status, body = self.call("transfer-api", "/api/internal/delivery-queries", c, k)   # external-api 전용
        self.assertEqual(status, 403)
        self.assertIn("허용되지 않은 서비스 연결", body)
        c, k = self.cert("external-api.client")
        self.assertEqual(self.call("transfer-api", "/api/export-requests/x/approve", c, k)[0], 403)  # internal-api 전용
        c, k = self.cert("transfer-api.client")
        self.assertEqual(self.call("internal-api", "/api/members", c, k)[0], 403)            # internal-web 전용
        c, k = self.cert("internal-web.client")
        self.assertEqual(self.call("internal-api", "/api/internal/my-status", c, k)[0], 403)  # transfer-api 전용
        got = self.denied[before:]
        self.assertEqual([a[1] for a in got], ["internal-api", "external-api", "transfer-api", "internal-web"])

    def test_health_open_to_all_pinned_callers(self):
        for server, name in (("transfer-api", "internal-api.client"), ("transfer-api", "external-api.client"),
                             ("internal-api", "internal-web.client"), ("internal-api", "transfer-api.client")):
            c, k = self.cert(name)
            self.assertEqual(self.call(server, "/health", c, k)[0], 200, name)

    def test_ca_keys_not_world_readable(self):
        for ca in ("server-ca", "client-ca-internal-api", "client-ca-transfer-api"):
            self.assertEqual(os.stat(self.d / f"{ca}.key").st_mode & 0o077, 0)


class PolicyTable(unittest.TestCase):
    def test_policy(self):
        from privacygate.mtls_server import allowed
        self.assertTrue(allowed("transfer-api", "external-api", "/api/internal/deliveries/1/download"))
        self.assertFalse(allowed("transfer-api", "external-api", "/api/export-requests"))
        self.assertFalse(allowed("transfer-api", None, "/api/export-requests"))
        self.assertTrue(allowed("transfer-api", None, "/health"))
        self.assertTrue(allowed("internal-api", "transfer-api", "/api/evidence-files"))
        self.assertTrue(allowed("internal-api", "internal-web", "/api/evidence-files"))
        self.assertFalse(allowed("internal-api", "internal-web", "/api/internal/my-status"))
        self.assertFalse(allowed("unknown", "internal-web", "/health"))

    def test_guard_off_without_policy(self):
        import asyncio
        from privacygate.mtls_server import PeerGuard
        seen = []

        async def app(scope, receive, send):
            seen.append(scope["path"])
        os.environ.pop("MTLS_PEER_POLICY", None)
        asyncio.run(PeerGuard(app)({"type": "http", "path": "/api/x"}, None, None))
        self.assertEqual(seen, ["/api/x"])

    def test_disabled_client_without_env(self):
        from privacygate import mtls
        for k in ("MTLS_CA_FILE", "MTLS_CERT_FILE", "MTLS_KEY_FILE"):
            os.environ.pop(k, None)
        self.assertEqual(mtls.client_options(), {})


if __name__ == "__main__":
    unittest.main()

"""실행 환경 검사: compose 망 분리, 비밀값 Git 제외, DB 스키마 불변식."""
import pathlib
import unittest

try:
    import yaml
except ImportError:  # PyYAML 없으면 건너뜀
    yaml = None

ROOT = pathlib.Path(__file__).resolve().parents[1]
PUBLIC = {"public-internal", "public-external", "public-auth"}


@unittest.skipIf(yaml is None, "PyYAML 필요")
class ComposeIsolation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
        cls.nets = {name: set(svc.get("networks", [])) for name, svc in cls.doc["services"].items()}

    def shared(self, a, b):
        return self.nets[a] & self.nets[b]

    def test_external_api_isolated(self):
        for other in ("internal-api", "business-db", "transfer-db", "internal-web"):
            self.assertFalse(self.shared("external-api", other), other)

    def test_db_only_by_owner(self):
        for db, owner in (("business-db", "internal-api"), ("transfer-db", "transfer-api")):
            for name in self.nets:
                if name not in (db, owner):
                    allowed = ({"audit-anchor-net"} if db == "business-db"
                               and name in ("audit-verifier", "audit-verifier-external") else set())
                    self.assertEqual(self.shared(db, name), allowed, f"{db}↔{name}")

    def test_audit_verifier_uses_only_private_anchor_network(self):
        services = self.doc["services"]
        for name in ("audit-verifier", "audit-verifier-external"):
            with self.subTest(service=name):
                svc = services[name]
                self.assertEqual(self.nets[name], {"audit-anchor-net"})
                self.assertFalse(svc.get("ports"))
                self.assertIn("audit-logs:/var/log/matchmaking", svc["volumes"])
                self.assertEqual(svc["environment"]["DATABASE_URL"], services["internal-api"]["environment"]["DATABASE_URL"])
                self.assertEqual(svc["environment"]["AUDIT_ANCHOR"], "1")
                self.assertTrue(svc["read_only"])
                self.assertEqual(svc["cap_drop"], ["ALL"])
                self.assertIn("no-new-privileges:true", svc["security_opt"])
                self.assertEqual(svc["restart"], "unless-stopped")

    def test_audit_verifiers_monitor_their_profile(self):
        services = self.doc["services"]
        internal = services["audit-verifier"]
        external = services["audit-verifier-external"]
        self.assertFalse(internal.get("profiles"))
        self.assertEqual(internal["environment"]["AUDIT_FILES"], "internal-api")
        self.assertEqual(set(internal["depends_on"]), {"internal-api", "business-db"})
        self.assertEqual(external["profiles"], ["external"])
        self.assertEqual(external["environment"]["AUDIT_FILES"], "transfer-api,external-api")
        self.assertEqual(set(external["depends_on"]), {"transfer-api", "external-api", "business-db"})

    def test_named_networks(self):
        self.assertEqual(self.shared("internal-api", "business-db"), {"business-net"})
        self.assertIn("transfer-net", self.shared("internal-api", "transfer-api"))
        self.assertIn("external-net", self.shared("external-web", "external-api"))

    def test_only_public_networks_open(self):
        for name, cfg in self.doc["networks"].items():
            if name not in PUBLIC:
                self.assertTrue(cfg.get("internal"), name)

    def test_ports_bound_to_localhost(self):
        for name, svc in self.doc["services"].items():
            for port in svc.get("ports", []):
                self.assertTrue(str(port).startswith("127.0.0.1:"), name)
            if svc.get("ports"):
                self.assertTrue(self.nets[name] & PUBLIC, name)

    def test_doc_inspector_isolated(self):
        """문서 파서는 internal-api 하고만 연결, 저장소·비밀값 없음, 읽기 전용."""
        svc = self.doc["services"]["doc-inspector"]
        self.assertEqual(self.nets["doc-inspector"], {"inspect-net"})
        for name in self.nets:
            if name not in ("doc-inspector", "internal-api"):
                self.assertFalse(self.shared("doc-inspector", name), name)
        self.assertFalse(svc.get("volumes") or svc.get("secrets") or svc.get("ports"))
        self.assertTrue(svc.get("read_only"))
        self.assertIn("ALL", svc.get("cap_drop", []))

    def test_storage_mounted_by_owner_only(self):
        owners = {"evidence-storage": "internal-api", "transfer-staging": "transfer-api",
                  "transfer-verified": "transfer-api"}
        for name, svc in self.doc["services"].items():
            for vol in svc.get("volumes", []):
                src = str(vol).split(":")[0]
                if src in owners:
                    self.assertEqual(name, owners[src], src)


@unittest.skipIf(yaml is None, "PyYAML 필요")
class Https(unittest.TestCase):
    def test_public_ports_are_tls(self):
        doc = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
        for name in ("internal-web", "external-web", "keycloak"):
            for port in doc["services"][name]["ports"]:
                self.assertTrue(str(port).endswith(":8443"), name)

    def test_env_example_https_and_secure_cookie(self):
        env = (ROOT / ".env.example").read_text(encoding="utf-8")
        for key in ("KC_PUBLIC_URL", "INTERNAL_BASE_URL", "EXTERNAL_BASE_URL"):
            self.assertRegex(env, rf"(?m)^{key}=https://")
        self.assertRegex(env, r"(?m)^COOKIE_SECURE=true$")
        self.assertRegex(env, r"(?m)^GATE_MODE=enforce$")         # 기본값은 통제 켜짐


class Gitignore(unittest.TestCase):
    def test_secrets_ignored(self):
        text = (ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn(".env", text.splitlines())
        self.assertIn("infra/secrets/*", text)
        self.assertIn("*.pem", text)


class TransferSchema(unittest.TestCase):
    SCHEMA = (ROOT / "infra/db/transfer/01-schema.sql").read_text(encoding="utf-8")

    def test_requester_not_approver(self):
        self.assertIn("CHECK (approver_id <> requester_id)", self.SCHEMA)

    def test_status_values(self):
        self.assertIn("'pending', 'passed', 'blocked', 'error'", self.SCHEMA)
        self.assertIn("'pending', 'approved', 'rejected', 'revoked', 'expired'", self.SCHEMA)

    def test_approval_pins_file(self):
        for col in ("approved_file_id", "approved_file_version", "approved_file_hash"):
            self.assertRegex(self.SCHEMA, rf"{col}\s+\w+\s+NOT NULL")


class AuditInsertOnly(unittest.TestCase):
    def test_both_dbs(self):
        for db in ("business", "transfer"):
            grants = (ROOT / f"infra/db/{db}/02-app-role.sh").read_text(encoding="utf-8")
            self.assertIn("GRANT INSERT ON audit_log", grants)
            self.assertNotRegex(grants, r"(UPDATE|DELETE)[^;]*audit_log")


if __name__ == "__main__":
    unittest.main()

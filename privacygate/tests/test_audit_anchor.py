"""감사 로그 앵커: 체인을 통째로 다시 계산한 위조·잘라내기·통째 교체를 예전 앵커로 찾는다."""
import json
import tempfile
import unittest
from pathlib import Path

from privacygate.audit import AuditWriter, anchor_problems, chain_hash, latest_point, verify_chain


class Anchor(unittest.TestCase):
    def setUp(self):
        self.path = Path(tempfile.mkdtemp()) / "transfer-api.json"
        w = AuditWriter("transfer-api", str(self.path))
        for i in range(10):
            w.record(trace_id=f"t{i}", action="delivery.download", result="allow", reason="ok")
        self.lines = self.path.read_text().splitlines()

    def forge(self, index):
        events = [json.loads(x) for x in self.lines]
        events[index]["reason"] = "forged"
        prev = events[index]["prev_hash"]
        for e in events[index:]:
            e["prev_hash"], e["hash"] = prev, None
            e["hash"] = chain_hash(prev, {k: v for k, v in e.items() if k != "hash"})
            prev = e["hash"]
        return [json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in events]

    def test_untouched_file_matches_anchor(self):
        anchor = latest_point(self.lines)
        self.assertEqual(anchor[0], 10)
        self.assertEqual(anchor_problems(self.lines, [anchor]), [])

    def test_recomputed_chain_passes_chain_check_but_fails_anchor(self):
        anchor = latest_point(self.lines)
        forged = self.forge(4)
        self.assertEqual(verify_chain(forged), [])                 # 체인만으로는 못 찾는다
        self.assertTrue(anchor_problems(forged, [anchor]))         # 앵커로 찾는다

    def test_forgery_after_anchor_is_not_hidden_by_old_anchor(self):
        # 앵커(seq 5) 이후 구간 위조는 다음 앵커가 필요하다 (앵커 간격 = 숨길 수 있는 구간)
        anchor = (5, json.loads(self.lines[4])["hash"])
        self.assertEqual(anchor_problems(self.forge(7), [anchor]), [])
        self.assertTrue(anchor_problems(self.forge(3), [anchor]))

    def test_truncation_and_replacement_detected(self):
        anchor = latest_point(self.lines)
        self.assertIn("없음", anchor_problems(self.lines[:6], [anchor])[0])
        self.assertTrue(anchor_problems([], [anchor]))


if __name__ == "__main__":
    unittest.main()

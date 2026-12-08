import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "cli"))

import protobuf_grpc_guard  # noqa: E402


class TestProtobufGrpcGuard(unittest.TestCase):
    def test_hardened_proto_scores_100(self) -> None:
        proto = (ROOT / "samples" / "hardened_billing.proto").read_text(encoding="utf-8")
        report = protobuf_grpc_guard.audit_proto(proto)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["grade"], "AIP_HARDENED")
        self.assertEqual(report["findingCount"], 0)

    def test_vulnerable_proto_catches_all_8_rules(self) -> None:
        proto = (ROOT / "samples" / "vulnerable_billing.proto").read_text(encoding="utf-8")
        report = protobuf_grpc_guard.audit_proto(proto)
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"PRO-00{i}" for i in range(1, 9)}
        self.assertEqual(rule_ids, expected)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["grade"], "AT_RISK")


if __name__ == "__main__":
    unittest.main(verbosity=2)

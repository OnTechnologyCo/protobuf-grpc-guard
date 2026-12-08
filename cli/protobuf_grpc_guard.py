#!/usr/bin/env python3
"""ProtoBuf & gRPC Guard — Zero-Dependency proto3 / Google AIP / gRPC Security Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Tuple


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

SENSITIVE_FIELD_RE = re.compile(
    r"\b(password|passwd|secret|api_?key|access_?token|refresh_?token|ssn|credit_?card|private_?key|cvv)\b",
    re.IGNORECASE,
)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def strip_proto_comments(proto: str) -> str:
    no_block = re.sub(r"/\*[\s\S]*?\*/", " ", proto)
    no_line = re.sub(r"//[^\r\n]*", " ", no_block)
    return no_line


def extract_blocks(cleaned: str, kind: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    pattern = re.compile(rf"\b{kind}\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{{([^}}]*)\}}")
    for m in pattern.finditer(cleaned):
        out.append((m.group(1), m.group(2)))
    return out


def audit_proto(proto_text: str) -> Dict[str, Any]:
    cleaned = strip_proto_comments(proto_text)
    findings: List[Finding] = []

    # PRO-001: syntax = "proto3" or edition = "2023"+
    has_proto3 = bool(re.search(r'\bsyntax\s*=\s*"proto3"\s*;', cleaned))
    has_edition = bool(re.search(r'\bedition\s*=\s*"20\d\d"\s*;', cleaned))
    if not has_proto3 and not has_edition:
        findings.append(
            Finding(
                rule_id="PRO-001",
                severity="HIGH",
                category="Protobuf Syntax",
                message="Missing 'syntax = \"proto3\";' (or Protobuf Editions) declaration.",
                remediation="Use 'syntax = \"proto3\";' (or 'edition = \"2023\";') at the top of the file.",
            )
        )

    # PRO-002: Versioned package declaration
    pkg_m = re.search(r"\bpackage\s+([A-Za-z0-9_.]+)\s*;", cleaned)
    if not pkg_m or not re.search(r"\.v\d+(alpha\d*|beta\d*)?$", pkg_m.group(1)):
        findings.append(
            Finding(
                rule_id="PRO-002",
                severity="HIGH",
                category="Package Versioning",
                message=f"Package is '{pkg_m.group(1) if pkg_m else 'missing'}' (expected versioned package like 'acme.billing.v1').",
                remediation="Declare a versioned package suffix (e.g., 'package acme.billing.v1;') to prevent symbol collisions.",
            )
        )

    messages = extract_blocks(cleaned, "message")
    enums = extract_blocks(cleaned, "enum")
    services = extract_blocks(cleaned, "service")

    msg_bodies: Dict[str, str] = {name: body for name, body in messages}

    # PRO-003 & PRO-005: Message field tags & debug_redact on secrets
    tag_issues: List[str] = []
    unredacted_secrets: List[str] = []

    field_re = re.compile(
        r"^\s*(?:repeated\s+|optional\s+)?(?:map<[^>]+>|[A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*(\[[^\]]*\])?\s*;"
    )

    for mname, body in messages:
        seen_tags = set()
        for raw_line in body.splitlines():
            line = raw_line.strip()
            fm = field_re.match(line)
            if not fm:
                continue
            fname, tag_str, opts_str = fm.group(1), fm.group(2), fm.group(3) or ""
            tag = int(tag_str)
            if 19000 <= tag <= 19999:
                tag_issues.append(f"{mname}.{fname} uses reserved tag {tag}")
            elif tag in seen_tags:
                tag_issues.append(f"{mname}.{fname} duplicates tag {tag}")
            seen_tags.add(tag)

            if SENSITIVE_FIELD_RE.search(fname) and "debug_redact" not in opts_str:
                unredacted_secrets.append(f"{mname}.{fname}")

    if tag_issues:
        findings.append(
            Finding(
                rule_id="PRO-003",
                severity="CRITICAL",
                category="Wire Format Safety",
                message=f"Invalid/duplicate field tag(s): {', '.join(tag_issues[:4])}.",
                remediation="Ensure unique field numbers outside the reserved 19000-19999 Protobuf internal range.",
            )
        )

    # PRO-004: Enum zero value must end with _UNSPECIFIED
    bad_enums: List[str] = []
    for ename, body in enums:
        zero_m = re.search(r"\b([A-Z0-9_]+)\s*=\s*0\s*;", body)
        if not zero_m or not zero_m.group(1).endswith("_UNSPECIFIED"):
            bad_enums.append(f"{ename} ({zero_m.group(1) if zero_m else 'no =0'})")
    if bad_enums:
        findings.append(
            Finding(
                rule_id="PRO-004",
                severity="HIGH",
                category="Enum Safety",
                message=f"Enum zero-value missing '_UNSPECIFIED' suffix: {', '.join(bad_enums[:4])}.",
                remediation="Name the 0-value '<ENUM_NAME>_UNSPECIFIED = 0;' so unset proto3 enums fail safely.",
            )
        )

    if unredacted_secrets:
        findings.append(
            Finding(
                rule_id="PRO-005",
                severity="CRITICAL",
                category="Secret Log Redaction",
                message=f"Sensitive field(s) missing '[debug_redact = true]': {', '.join(unredacted_secrets[:4])}.",
                remediation="Annotate sensitive fields with '[debug_redact = true]' to prevent plaintext log leaks.",
            )
        )

    # PRO-006 & PRO-007: RPC naming & AIP-158 pagination on List* RPCs
    unpaginated_lists: List[str] = []
    bad_rpc_names: List[str] = []
    rpc_re = re.compile(
        r"\brpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)"
    )
    for sname, body in services:
        for rm in rpc_re.finditer(body):
            rpc_name, req_type, resp_type = rm.group(1), rm.group(2), rm.group(3)
            if req_type != f"{rpc_name}Request" or resp_type != f"{rpc_name}Response":
                bad_rpc_names.append(f"{sname}.{rpc_name}({req_type}) -> {resp_type}")
            if rpc_name.startswith("List") and req_type in msg_bodies:
                req_body = msg_bodies[req_type]
                if not (re.search(r"\bpage_size\b", req_body) and re.search(r"\bpage_token\b", req_body)):
                    unpaginated_lists.append(f"{sname}.{rpc_name} ({req_type})")

    if unpaginated_lists:
        findings.append(
            Finding(
                rule_id="PRO-006",
                severity="HIGH",
                category="AIP-158 Pagination",
                message=f"List RPC request(s) missing page_size/page_token: {', '.join(unpaginated_lists[:4])}.",
                remediation="Add 'int32 page_size' and 'string page_token' per Google AIP-158 to prevent unbounded dumps.",
            )
        )

    if bad_rpc_names:
        findings.append(
            Finding(
                rule_id="PRO-007",
                severity="MEDIUM",
                category="gRPC Evolution",
                message=f"RPC(s) violate <Method>Request/<Method>Response convention: {', '.join(bad_rpc_names[:3])}.",
                remediation="Use dedicated <RpcName>Request and <RpcName>Response wrapper messages for safe API evolution.",
            )
        )

    # PRO-008: option go_package
    if not re.search(r'\boption\s+go_package\s*=\s*"[^"]+"\s*;', cleaned):
        findings.append(
            Finding(
                rule_id="PRO-008",
                severity="MEDIUM",
                category="Codegen Hygiene",
                message="Missing 'option go_package = \"...\";' declaration for deterministic SDK generation.",
                remediation="Specify 'option go_package = \"github.com/org/repo/gen/go/pkg/v1;pkgv1\";'.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "AIP_HARDENED"
    elif score >= 50:
        grade = "NEEDS_FIXES"
    else:
        grade = "AT_RISK"

    return {
        "messageCount": len(messages),
        "serviceCount": len(services),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="ProtoBuf & gRPC Guard — proto3 / Google AIP / gRPC Security & Compatibility Auditor"
    )
    parser.add_argument("proto_file", help="Path to .proto schema file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.proto_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    report = audit_proto(path.read_text(encoding="utf-8-sig"))
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"ProtoBuf & gRPC Guard — {path.name}")
        print(f"Messages: {report['messageCount']} | Services: {report['serviceCount']} | Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: Protobuf schema satisfies all 8 Google AIP & gRPC security checks.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())

# ProtoBuf & gRPC Guard

**Zero-Dependency Protocol Buffers (`proto3` / Editions) & Google AIP-158 gRPC Security & Compatibility Auditor.**

- **Live Privacy-Safe Web Auditor (100% Client-Side):** https://ontechnologyco.github.io/protobuf-grpc-guard/
- **Release ZIP:** https://github.com/OnTechnologyCo/protobuf-grpc-guard/releases/tag/v1.0.0

## Why ProtoBuf & gRPC Guard?
Unvalidated `.proto` schemas introduce wire-format corruption (`19000`–`19999` reserved tags, duplicate field numbers), silent enum zero-value bugs, plaintext secret log leaks (missing `debug_redact = true`), and unpaginated `List*` DoS endpoints. `protobuf-grpc-guard` audits `.proto` files in CI/CD or directly in your browser with zero external dependencies.

## 8 Protobuf / Google AIP / gRPC Rules
| Rule | Severity | Category | Check |
|---|---|---|---|
| `PRO-001` | HIGH | Protobuf Syntax | Missing `syntax = "proto3";` or Protobuf Editions |
| `PRO-002` | HIGH | Package Versioning | Missing versioned `package` (e.g., `acme.billing.v1`) |
| `PRO-003` | CRITICAL | Wire Format Safety | Reserved tag `19000`–`19999` or duplicate field number |
| `PRO-004` | HIGH | Enum Safety | `= 0` enum entry missing `_UNSPECIFIED` suffix |
| `PRO-005` | CRITICAL | Secret Log Redaction | Sensitive fields (`password`, `api_key`, `ssn`) missing `debug_redact = true` |
| `PRO-006` | HIGH | AIP-158 Pagination | `List*` RPC request missing `page_size` / `page_token` |
| `PRO-007` | MEDIUM | gRPC Evolution | RPC missing `<Method>Request` / `<Method>Response` wrapper naming |
| `PRO-008` | MEDIUM | Codegen Hygiene | Missing `option go_package = "...";` |

## Quickstart (CLI)
```bash
python cli/protobuf_grpc_guard.py samples/hardened_billing.proto
python cli/protobuf_grpc_guard.py samples/vulnerable_billing.proto --json
```

## Run Tests
```bash
python -m unittest discover -v
```

## License
MIT

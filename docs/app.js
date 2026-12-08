(function () {
  "use strict";

  const SEVERITY_PENALTY = { CRITICAL: 20, HIGH: 15, MEDIUM: 10, LOW: 5 };
  const SENSITIVE_FIELD_RE = /\b(password|passwd|secret|api_?key|access_?token|refresh_?token|ssn|credit_?card|private_?key|cvv)\b/i;

  const SAMPLE_VULNERABLE = [
    'syntax = "proto2";',
    "",
    "package billing;",
    "",
    "enum InvoiceStatus {",
    "  ACTIVE = 0;",
    "  PAID = 1;",
    "}",
    "",
    "message ListInvoicesRequest {",
    "  string account_id = 1;",
    "  string password = 19001;",
    "}",
    "",
    "message InvoiceList {",
    "  repeated string invoice_ids = 1;",
    "}",
    "",
    "service BillingService {",
    "  rpc ListInvoices(ListInvoicesRequest) returns (InvoiceList);",
    "}"
  ].join("\n");

  const SAMPLE_HARDENED = [
    'syntax = "proto3";',
    "",
    "package acme.billing.v1;",
    "",
    'option go_package = "github.com/acme/apis/gen/go/billing/v1;billingv1";',
    "",
    "enum InvoiceStatus {",
    "  INVOICE_STATUS_UNSPECIFIED = 0;",
    "  INVOICE_STATUS_OPEN = 1;",
    "  INVOICE_STATUS_PAID = 2;",
    "}",
    "",
    "message CreateApiKeyRequest {",
    "  string label = 1;",
    "  string api_key = 2 [debug_redact = true];",
    "}",
    "",
    "message CreateApiKeyResponse {",
    "  string key_id = 1;",
    "}",
    "",
    "message ListInvoicesRequest {",
    "  int32 page_size = 1;",
    "  string page_token = 2;",
    "}",
    "",
    "message ListInvoicesResponse {",
    "  repeated string invoice_ids = 1;",
    "  string next_page_token = 2;",
    "}",
    "",
    "service BillingService {",
    "  rpc CreateApiKey(CreateApiKeyRequest) returns (CreateApiKeyResponse);",
    "  rpc ListInvoices(ListInvoicesRequest) returns (ListInvoicesResponse);",
    "}"
  ].join("\n");

  function stripComments(proto) {
    return String(proto || "")
      .replace(/\/\*[\s\S]*?\*\//g, " ")
      .replace(/\/\/[^\r\n]*/g, " ");
  }

  function extractBlocks(cleaned, kind) {
    const out = [];
    const re = new RegExp("\\b" + kind + "\\s+([A-Za-z_][A-Za-z0-9_]*)\\s*\\{([^}]*)\\}", "g");
    let m;
    while ((m = re.exec(cleaned)) !== null) {
      out.push({ name: m[1], body: m[2] });
    }
    return out;
  }

  function auditProto(protoText) {
    const cleaned = stripComments(protoText);
    const findings = [];

    const hasProto3 = /\bsyntax\s*=\s*"proto3"\s*;/.test(cleaned);
    const hasEdition = /\bedition\s*=\s*"20\d\d"\s*;/.test(cleaned);
    if (!hasProto3 && !hasEdition) {
      findings.push({
        rule_id: "PRO-001",
        severity: "HIGH",
        category: "Protobuf Syntax",
        message: 'Missing \'syntax = "proto3";\' (or Protobuf Editions) declaration.',
        remediation: 'Use \'syntax = "proto3";\' (or \'edition = "2023";\') at the top of the file.'
      });
    }

    const pkgM = /\bpackage\s+([A-Za-z0-9_.]+)\s*;/.exec(cleaned);
    if (!pkgM || !/\.v\d+(alpha\d*|beta\d*)?$/.test(pkgM[1])) {
      findings.push({
        rule_id: "PRO-002",
        severity: "HIGH",
        category: "Package Versioning",
        message: "Package is '" + (pkgM ? pkgM[1] : "missing") + "' (expected versioned package like 'acme.billing.v1').",
        remediation: "Declare a versioned package suffix (e.g., 'package acme.billing.v1;')."
      });
    }

    const messages = extractBlocks(cleaned, "message");
    const enums = extractBlocks(cleaned, "enum");
    const services = extractBlocks(cleaned, "service");

    const msgBodies = {};
    messages.forEach(function (m) { msgBodies[m.name] = m.body; });

    const tagIssues = [];
    const unredacted = [];
    const fieldRe = /^\s*(?:repeated\s+|optional\s+)?(?:map<[^>]+>|[A-Za-z0-9_.]+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(\d+)\s*(\[[^\]]*\])?\s*;/;

    messages.forEach(function (msg) {
      const seen = new Set();
      msg.body.split(/\r?\n/).forEach(function (rawLine) {
        const fm = fieldRe.exec(rawLine.trim());
        if (!fm) return;
        const fname = fm[1];
        const tag = parseInt(fm[2], 10);
        const opts = fm[3] || "";
        if (tag >= 19000 && tag <= 19999) {
          tagIssues.push(msg.name + "." + fname + " uses reserved tag " + tag);
        } else if (seen.has(tag)) {
          tagIssues.push(msg.name + "." + fname + " duplicates tag " + tag);
        }
        seen.add(tag);

        if (SENSITIVE_FIELD_RE.test(fname) && !opts.includes("debug_redact")) {
          unredacted.push(msg.name + "." + fname);
        }
      });
    });

    if (tagIssues.length > 0) {
      findings.push({
        rule_id: "PRO-003",
        severity: "CRITICAL",
        category: "Wire Format Safety",
        message: "Invalid/duplicate field tag(s): " + tagIssues.slice(0, 4).join(", ") + ".",
        remediation: "Ensure unique field numbers outside the reserved 19000-19999 Protobuf range."
      });
    }

    const badEnums = [];
    enums.forEach(function (en) {
      const zm = /\b([A-Z0-9_]+)\s*=\s*0\s*;/.exec(en.body);
      if (!zm || !zm[1].endsWith("_UNSPECIFIED")) {
        badEnums.push(en.name + " (" + (zm ? zm[1] : "no =0") + ")");
      }
    });
    if (badEnums.length > 0) {
      findings.push({
        rule_id: "PRO-004",
        severity: "HIGH",
        category: "Enum Safety",
        message: "Enum zero-value missing '_UNSPECIFIED' suffix: " + badEnums.slice(0, 4).join(", ") + ".",
        remediation: "Name the 0-value '<ENUM_NAME>_UNSPECIFIED = 0;' so unset proto3 enums fail safely."
      });
    }

    if (unredacted.length > 0) {
      findings.push({
        rule_id: "PRO-005",
        severity: "CRITICAL",
        category: "Secret Log Redaction",
        message: "Sensitive field(s) missing '[debug_redact = true]': " + unredacted.slice(0, 4).join(", ") + ".",
        remediation: "Annotate sensitive fields with '[debug_redact = true]' to prevent plaintext log leaks."
      });
    }

    const unpaginated = [];
    const badRpcs = [];
    const rpcRe = /\brpc\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)\s*returns\s*\(\s*(?:stream\s+)?([A-Za-z0-9_.]+)\s*\)/g;
    services.forEach(function (svc) {
      let rm;
      rpcRe.lastIndex = 0;
      while ((rm = rpcRe.exec(svc.body)) !== null) {
        const rpcName = rm[1];
        const reqType = rm[2];
        const respType = rm[3];
        if (reqType !== rpcName + "Request" || respType !== rpcName + "Response") {
          badRpcs.push(svc.name + "." + rpcName + "(" + reqType + ") -> " + respType);
        }
        if (rpcName.startsWith("List") && Object.prototype.hasOwnProperty.call(msgBodies, reqType)) {
          const rb = msgBodies[reqType];
          if (!(/\bpage_size\b/.test(rb) && /\bpage_token\b/.test(rb))) {
            unpaginated.push(svc.name + "." + rpcName + " (" + reqType + ")");
          }
        }
      }
    });

    if (unpaginated.length > 0) {
      findings.push({
        rule_id: "PRO-006",
        severity: "HIGH",
        category: "AIP-158 Pagination",
        message: "List RPC request(s) missing page_size/page_token: " + unpaginated.slice(0, 4).join(", ") + ".",
        remediation: "Add 'int32 page_size' and 'string page_token' per Google AIP-158."
      });
    }
    if (badRpcs.length > 0) {
      findings.push({
        rule_id: "PRO-007",
        severity: "MEDIUM",
        category: "gRPC Evolution",
        message: "RPC(s) violate <Method>Request/<Method>Response convention: " + badRpcs.slice(0, 3).join(", ") + ".",
        remediation: "Use dedicated <RpcName>Request and <RpcName>Response wrapper messages."
      });
    }

    if (!/\boption\s+go_package\s*=\s*"[^"]+"\s*;/.test(cleaned)) {
      findings.push({
        rule_id: "PRO-008",
        severity: "MEDIUM",
        category: "Codegen Hygiene",
        message: 'Missing \'option go_package = "...";\' declaration for deterministic SDK generation.',
        remediation: 'Specify \'option go_package = "github.com/org/repo/gen/go/pkg/v1;pkgv1";\'.'
      });
    }

    const penalty = findings.reduce(function (acc, f) {
      return acc + (SEVERITY_PENALTY[f.severity] || 10);
    }, 0);
    const score = Math.max(0, 100 - penalty);
    const hasCritical = findings.some(function (f) { return f.severity === "CRITICAL"; });
    const grade = score >= 85 && !hasCritical ? "AIP_HARDENED" : score >= 50 ? "NEEDS_FIXES" : "AT_RISK";

    return { messageCount: messages.length, serviceCount: services.length, score: score, grade: grade, findings: findings };
  }

  function renderAudit(protoText) {
    const report = auditProto(protoText);
    const banner = document.getElementById("scoreBanner");
    const list = document.getElementById("findingsList");
    const meta = document.getElementById("metaBadge");

    while (list.firstChild) list.removeChild(list.firstChild);

    meta.textContent = "Messages: " + report.messageCount + " · Services: " + report.serviceCount;
    banner.className = "score-banner " + (report.grade === "AIP_HARDENED" ? "pass" : report.grade === "NEEDS_FIXES" ? "warn" : "fail");
    banner.textContent = "Protobuf & gRPC Score: " + report.score + "/100 (" + report.grade + ") · " + report.findings.length + " finding(s)";

    if (report.findings.length === 0) {
      const li = document.createElement("li");
      li.className = "finding-item";
      li.textContent = "PASS: All 8 Protocol Buffers & Google AIP-158 security checks satisfied.";
      list.appendChild(li);
      return;
    }

    report.findings.forEach(function (f) {
      const li = document.createElement("li");
      li.className = "finding-item";

      const head = document.createElement("div");
      head.className = "finding-head";

      const sev = document.createElement("span");
      sev.className = "sev sev-" + f.severity;
      sev.textContent = f.severity;

      const title = document.createElement("span");
      title.textContent = f.rule_id + " · " + f.category;

      head.appendChild(sev);
      head.appendChild(title);

      const msg = document.createElement("p");
      msg.className = "finding-msg";
      msg.textContent = f.message;

      const fix = document.createElement("p");
      fix.className = "finding-fix";
      fix.textContent = "Fix: " + f.remediation;

      li.appendChild(head);
      li.appendChild(msg);
      li.appendChild(fix);
      list.appendChild(li);
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    const input = document.getElementById("protoInput");
    document.getElementById("auditBtn").addEventListener("click", function () {
      renderAudit(input.value);
    });
    document.getElementById("loadVulnerableBtn").addEventListener("click", function () {
      input.value = SAMPLE_VULNERABLE;
      renderAudit(input.value);
    });
    document.getElementById("loadHardenedBtn").addEventListener("click", function () {
      input.value = SAMPLE_HARDENED;
      renderAudit(input.value);
    });
    document.getElementById("fileInput").addEventListener("change", function (ev) {
      const file = ev.target.files && ev.target.files[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = function () {
        input.value = String(reader.result || "");
        renderAudit(input.value);
      };
      reader.readAsText(file);
    });

    input.value = SAMPLE_VULNERABLE;
    renderAudit(input.value);
  });
})();

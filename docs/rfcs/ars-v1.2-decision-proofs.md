# RFC-002: ARS v1.2 — Signed Per-Step Decision Proofs & Queryable HITL Attestations

- **Status:** Adopted in **ARS v1.2** (Open for Community Review & v1.2.x Co-Author Refinements)
- **Target Standard:** Agent Readiness Standard (`ARS v1.2`, backwards-compatible with `v1.0` & `v1.1`)
- **Canonical Proof Schema:** [`schemas/decision-proof-v1.2.json`](https://aiagent.org/schemas/decision-proof-v1.2.json) *(draft mirror kept at `decision-proof-v1.2-draft.json`)*
- **Standard Portal:** [ARS v1.2 (`aiagent.org/standard`)](https://aiagent.org/standard/)
- **License:** CC-BY-4.0

---

## 1. Problem Statement: Log Archaeology vs. Queryable Proofs

Most production AI agent stacks log unstructured text traces (or raw OpenTelemetry spans) and hope they are enough when an incident happens. When a multi-step agent triggers an unintended refund, emails the wrong customer, or mutates a database row, the hardest part of incident response is rarely inspecting the raw LLM completion—it is reconstructing **which step decided what, with what exact arguments, under whose authority, and whether a human actually approved the exact payload that ran**.

`ARS v1.1` introduced deterministic `run-step-args-hash` idempotency keys and per-tool `requiresHitl` / `retryPolicy` contracts in `agent.json`. However, `ARS v1.1` does not yet standardize a **signed, queryable per-step proof record** emitted by the runtime gateway.

Without a minimal proof primitive:
1. Post-mortems degrade into manual log archaeology across model logs, tool logs, and Slack/UI approval threads.
2. Human-in-the-loop approvals risk becoming *audit theatre* if the approval isn't cryptographically bound to `argsSha256` (allowing silent argument drift between approval and execution).
3. Debuggers, compliance tools, and CI replay harnesses cannot query a single portable schema across frameworks (LangGraph, CrewAI, Google ADK, OpenAI Agents SDK, TypeScript pipelines).

---

## 2. Proposed `agent.json` Extension (`ARS v1.2`)

Under `ARS v1.2`, `agent.json` adds an optional `observability.decisionProof` block:

```json
{
  "observability": {
    "opentelemetry": true,
    "minGoldenPassRatePct": 95,
    "decisionProof": {
      "enabled": true,
      "signingAlgorithm": "Ed25519",
      "hashChained": true,
      "chainTopology": "linear",
      "canonicalization": "rfc8785-jcs",
      "bindHitlToArgsHash": true,
      "retentionDays": 90,
      "proofSchema": "https://aiagent.org/schemas/decision-proof-v1.2.json"
    }
  }
}
```

### Proposed CI & Grader Rules (`ars-check.mjs` / `/api/mcp`)
- **Backwards-compatible:** Existing `v1.0` and `v1.1` manifests remain valid.
- **v1.2 Strict Check:** When `schemaVersion` is `"1.2.0"` and any tool declares `sideEffect: "non-idempotent-write"` or `requiresHitl: true`, `observability.decisionProof.enabled` and `bindHitlToArgsHash` MUST be `true` (and `signingAlgorithm` MUST be `Ed25519` or `ES256` in production).

---

## 3. Minimal Signed Step Proof Envelope

Every state-relevant step emits one canonical JSON record validated by [`decision-proof-v1.2.json`](https://aiagent.org/schemas/decision-proof-v1.2.json):

```json
{
  "schemaVersion": "1.2.0",
  "runId": "01JGQ9K7N2W8V4P3X6R5M1T9BZ",
  "stepId": "step-04",
  "stepIndex": 4,
  "prevStepHash": "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  "timestamp": "2026-12-21T17:42:11.204Z",
  "actorPrincipal": "oauth2:user:alice@acme.io",
  "agentId": "billing-triage-agent",
  "agentVersion": "1.4.2",
  "modelId": "claude-opus-5-5",
  "decisionType": "tool-call",
  "toolName": "issue_stripe_refund",
  "sideEffect": "non-idempotent-write",
  "idempotencyKey": "sha256:4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "idempotencyKeyStrategy": "business-entity-key",
  "preconditionCheckSha256": "sha256:7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730",
  "argsSha256": "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "hitlApproval": {
    "approverPrincipal": "oidc:human:finance-lead@acme.io",
    "decision": "approved",
    "approvedAt": "2026-12-21T17:42:08.912Z",
    "expiresAt": "2026-12-21T17:52:08.912Z",
    "approvalHash": "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"
  },
  "outcomeStatus": "executed",
  "otelTraceId": "4bf92f3577b34da6a3ce929d0e0e4736",
  "signature": {
    "alg": "Ed25519",
    "keyId": "kms://prod-agent-gateway/ed25519-2026-q4",
    "sig": "MEUCIQDf...base64url..."
  }
}
```

### Core Design Invariants
1. **Hash-only payload binding (`argsSha256`):** Audit records stay small and PII-safe by hashing canonicalized (RFC 8785 JCS) tool arguments instead of storing raw customer secrets in append-only logs.
2. **Tamper-evident chain (`prevStepHash` / `parentStepHashes[]`):** Each step references the SHA-256 digest of the previous signed record (or parent records in parallel fan-out DAGs), making dropped, reordered, or duplicate `stepId` steps immediately detectable.
3. **Anti-replay HITL attestation (`hitlApproval.approvalHash` + `expiresAt`):** Binds `approverPrincipal|runId|stepId|toolName|argsSha256` (backwards-compatible with the 4-tuple without `toolName`), enforces `decision === "approved"` before execution, and blocks expired approvals.
4. **Immutable business-entity keys + provider-state guard (`preconditionCheckSha256`):** `idempotencyKeyFields` must contain immutable domain IDs only (never derived values like `amount_cents`), paired with an authoritative upstream state read (`preconditionCheck: "read-provider-state"`) hashed into `preconditionCheckSha256`.
5. **Signed outside the LLM & verifiable offline:** The deterministic runtime gateway signs canonical JSON (excluding `signature`) with `Ed25519` or `ES256`, verifiable offline via `node ars-check.mjs --verify-proofs trace.jsonl --jwks keys.json` (or `--public-key pub.pem`).

---

## 3.1 Parallel Fan-Out & Fan-In DAG Specification (Adopted)

Because concurrent tool calls inside a single turn have **no natural sibling ordering**, ARS v1.2 supports native **parent-hash DAGs** via `parentStepHashes: string[]` (in place of a forced linear `prevStepHash`):

- **Root step:** `parentStepHashes: []` (and omit `prevStepHash` or set `prevStepHash: null`).
- **Start-time `stepId` invariant:** `stepId` **MUST** be assigned when a step **starts** (never at flush time), so concurrent out-of-order flushing cannot break parent/child references.
- **Parallel fan-out siblings:** Two or more concurrent steps may share the **same `stepIndex`** (e.g., depth `1`) and point to the same parent digest (`parentStepHashes: [hash(step-00)]`). Completion/flush order in JSONL does not matter.
- **Fan-in / join step:** A downstream step (e.g., `step-02`) lists all causal parent digests (`parentStepHashes: [hash(step-01a), hash(step-01b)]`).
- **Per-step batch evaluation commitment (`evaluationsSha256` + `evaluationCount`):** For filter, rerank, or candidate-selection steps that evaluate many items (e.g., 10–20 candidates in one step), emit **one proof envelope per step** (~11.3% overhead on a real 5-step / 19-evaluation pipeline trace) with `evaluationsSha256` committing to the canonical JSON of the evaluations array instead of emitting per-evaluation envelopes (~43.1%+ overhead).
- **Exact Cross-SDK Canonicalization & Omitted Optional Fields (RFC 8785 JCS):**
  - `canonicalJson(obj)`: recursively sort object keys lexicographically (RFC 8785 JCS) with UTF-8 encoding and no extra whitespace.
  - **Omitted / unset optional fields MUST be omitted** from the JSON object prior to hashing and signing — **never** emit `"field": null` or `"field": ""` for absent optional properties (use `exclude_none=True` in Python/Pydantic, `omitempty` in Go, and omit `undefined` keys in TypeScript/JS). Otherwise the same step produces different SHA-256 digests across SDKs.
  - **Only permitted `null` value:** `"prevStepHash": null` on a linear chain root (`stepIndex: 0`). DAG roots SHOULD use `"parentStepHashes": []` and omit `prevStepHash`.
  - **Step digest (used inside downstream `parentStepHashes` / `prevStepHash`):** `sha256:` + lowercase hex SHA-256 of `canonicalJson(fullSignedRecord)`.
  - **Signature payload (`signature.sig`):** base64 or base64url `Ed25519` / `ES256` signature over UTF-8 bytes of `canonicalJson(recordWithoutSignature)`.
  - **Omitted input / empty-args convention:** when a step has no tool arguments or metadata (e.g., `evaluation`, `model-call`, `final-response`), hash `"{}"` → `sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`.
- **Downloadable Conformance Test Vector (Ed25519-signed 4-step parallel fan-out/fan-in + 10-evaluation filter DAG):**
  - Trace: [`https://aiagent.org/schemas/examples/ars-v1.2-dag-trace.jsonl`](https://aiagent.org/schemas/examples/ars-v1.2-dag-trace.jsonl)
  - Public JWKS: [`https://aiagent.org/schemas/examples/ars-v1.2-test-jwks.json`](https://aiagent.org/schemas/examples/ars-v1.2-test-jwks.json)
  - Verify locally: `curl -fsSL https://aiagent.org/cli/ars-check.mjs | node - --verify-proofs ars-v1.2-dag-trace.jsonl --jwks ars-v1.2-test-jwks.json`
- **Verifier guarantees (`ars-check.mjs --verify-proofs`):** 2-pass graph resolution, duplicate `stepId` rejection, causal parent→child checks (never false-warning between concurrent siblings), 3-color DFS acyclicity check, strict `kid` matching on `--jwks`, and real Ed25519/ES256 verification.

### Contributors & Empirical Feedback
- **Shreenarayan Jaiswal** — X-Ray LLM pipeline trace benchmark (`11.3%` per-step vs `43.1%` per-evaluation overhead), `evaluationsSha256` batch commitment design, start-time `stepId` invariant, and cross-SDK omitted-optional-field canonicalization rule.

---

## 4. Implementation Status & Open Questions for Co-Authors

1. **Minimal required fields:** Is the required field set (`runId`, `stepId`, `stepIndex`, `timestamp`, `actorPrincipal`, `decisionType`, `argsSha256`, `signature`) small enough for sub-millisecond overhead in TypeScript/Python pipelines?
2. **Parallel fan-out & fan-in DAGs (Adopted):** Implemented in `schemas/decision-proof-v1.2.json` and `cli/ars-check.mjs` via `parentStepHashes[]`, 2-pass graph resolution, and cycle detection.
3. **OpenTelemetry bridge:** Should proof digests also be emitted as standardized OTel span attributes (e.g., `ars.proof.sha256`, `ars.hitl.approval_hash`) so existing trace backends can index them out of the box?
4. **Offline cryptographic verification (Adopted):** Implemented in `cli/ars-check.mjs --verify-proofs trace.jsonl --jwks keys.json` (or `--public-key pub.pem`).

---

## 5. How to Comment or Co-Author

- Send amendment proposals or co-author requests to [`feedback@aiagent.org`](mailto:feedback@aiagent.org?subject=RFC-002%20ARS%20v1.2%20Signed%20Decision%20Proofs)
- Reference the canonical public artifacts directly:
  - RFC specification: `https://aiagent.org/docs/rfcs/ars-v1.2-decision-proofs.md`
  - Adopted JSON Schema: `https://aiagent.org/schemas/decision-proof-v1.2.json`
  - Conformance suite manifest (6 vectors: 1 valid parallel DAG + 5 negative tampering/cycle/HITL/cross-run vectors): `https://aiagent.org/schemas/examples/conformance-manifest.json`
  - Conformance test vector + JWKS: `https://aiagent.org/schemas/examples/ars-v1.2-dag-trace.jsonl` · `https://aiagent.org/schemas/examples/ars-v1.2-test-jwks.json`
  - Offline verifier CLI (Node.js): `curl -fsSL https://aiagent.org/cli/ars-check.mjs | node - --verify-proofs trace.jsonl`
- **Reference Implementations (Interop-Verified):**
  - **Node.js CLI & GitHub Action (`aiagent.org`):** [`aiagent.org/cli/ars-check.mjs`](https://aiagent.org/cli/ars-check.mjs) · GitHub mirror: [`ashishcsingh/aiagents`](https://github.com/ashishcsingh/aiagents) (6/6 conformance vectors)
  - **Python 3 Reference Emitter + Verifier (`aiagent.org`, zero-dependency stdlib + RFC 8032 Ed25519):** [`aiagent.org/cli/ars_proof.py`](https://aiagent.org/cli/ars_proof.py) — passes all 6 conformance vectors and bidirectional Python ↔ Node Ed25519/JWKS DAG verification (`curl -fsSL https://aiagent.org/cli/ars_proof.py | python3 - --verify-proofs trace.jsonl --jwks keys.json`).
  - **Go 1.21+ Reference Verifier (`aiagent.org`, zero-dependency stdlib `crypto/ed25519`):** [`aiagent.org/cli/ars_proof.go`](https://aiagent.org/cli/ars_proof.go) — passes all 6 conformance vectors (strict JWKS `kid` matching, 2-pass DAG cycle detection, HITL enforcement).
  - **TypeScript Reference Emitter + Verifier (Community, dependency-free):** [`shreenarayan123/ars-proof-ts`](https://github.com/shreenarayan123/ars-proof-ts) by Shreenarayan Jaiswal — passes the RFC-002 conformance DAG vector and bidirectional Ed25519/JWKS round-trip verification against `ars-check.mjs --verify-proofs`.
- To register an ARS v1.2-compliant open-source agent, submit to the public community registry: [`ashishcsingh/aiagents`](https://github.com/ashishcsingh/aiagents/issues/new?template=submit_agent.yml).

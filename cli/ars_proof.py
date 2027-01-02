#!/usr/bin/env python3
"""
aiagent.org — ARS v1.2 (RFC-002) Reference Python Emitter & Verifier (cli/ars_proof.py)

Zero-dependency Python 3.9+ library & CLI implementing:
- RFC-002 Canonical JSON (lexicographically sorted keys, compact UTF-8, omitted optional fields)
- Single-envelope evaluations commitment (evaluationsSha256 + evaluationCount)
- 2-pass linear & parallel fan-out/fan-in parent-hash DAG verification + 3-color DFS cycle detection
- HITL approvalHash binding, expiry enforcement & rejected-execution blocking
- Pure-Python RFC 8032 Ed25519 signing, verification & JWKS (OKP/Ed25519) strict kid matching

Usage:
  python3 cli/ars_proof.py --verify-proofs schemas/examples/ars-v1.2-dag-trace.jsonl \\
      --jwks schemas/examples/ars-v1.2-test-jwks.json --json
  python3 cli/ars_proof.py --self-test
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

SHA256_RE = re.compile(r"^sha256:[a-f0-9]{64}$")

# ---------------------------------------------------------------------------
# Pure-Python RFC 8032 Ed25519 (Curve25519 / Twisted Edwards, Zero Dependencies)
# ---------------------------------------------------------------------------
_P = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _ed_recover_x(y: int, sign: int) -> Optional[int]:
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow((_D * y * y + 1) % _P, _P - 2, _P) % _P
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = (x * _I) % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


def _ed_point_add(p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _P
    b = ((y1 + x1) * (y2 + x2)) % _P
    c = (2 * t1 * t2 * _D) % _P
    d = (2 * z1 * z2) % _P
    e = (b - a) % _P
    f = (d - c) % _P
    g = (d + c) % _P
    h = (b + a) % _P
    return ((e * f) % _P, (g * h) % _P, (f * g) % _P, (e * h) % _P)


def _ed_scalar_mul(pt: Tuple[int, int, int, int], s: int) -> Tuple[int, int, int, int]:
    acc = (0, 1, 1, 0)
    cur = pt
    while s > 0:
        if s & 1:
            acc = _ed_point_add(acc, cur)
        cur = _ed_point_add(cur, cur)
        s >>= 1
    return acc


def _ed_point_compress(pt: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, _P - 2, _P)
    x = (x * zi) % _P
    y = (y * zi) % _P
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


def _ed_point_decompress(raw: bytes) -> Optional[Tuple[int, int, int, int]]:
    if len(raw) != 32:
        return None
    y = int.from_bytes(raw, "little")
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _P)


_GY = (4 * pow(5, _P - 2, _P)) % _P
_GX = _ed_recover_x(_GY, 0)
assert _GX is not None
_G = (_GX, _GY, 1, (_GX * _GY) % _P)


def _b64_any_decode(s: str) -> bytes:
    clean = s.strip().replace("-", "+").replace("_", "/")
    pad = "=" * ((4 - len(clean) % 4) % 4)
    return base64.b64decode(clean + pad, validate=True)


def _b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def _b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def generate_ed25519_keypair(kid: str = "py-ars-k1") -> Tuple[bytes, Dict[str, Any]]:
    """Generate a random 32-byte Ed25519 seed and its public JWK."""
    seed = os.urandom(32)
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    pub = _ed_point_compress(_ed_scalar_mul(_G, a))
    jwk = {"kty": "OKP", "crv": "Ed25519", "x": _b64url_encode(pub), "kid": kid}
    return seed, jwk


def ed25519_public_from_seed(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _ed_point_compress(_ed_scalar_mul(_G, a))


def sign_ed25519(seed: bytes, message: bytes) -> bytes:
    """RFC 8032 Ed25519 detached signature (64 bytes)."""
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pub = _ed_point_compress(_ed_scalar_mul(_G, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    r_enc = _ed_point_compress(_ed_scalar_mul(_G, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify_ed25519(pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
    """RFC 8032 Ed25519 verification."""
    if len(pub_bytes) != 32 or len(sig_bytes) != 64:
        return False
    a_pt = _ed_point_decompress(pub_bytes)
    r_pt = _ed_point_decompress(sig_bytes[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig_bytes[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(hashlib.sha512(sig_bytes[:32] + pub_bytes + message).digest(), "little") % _L
    lhs = _ed_scalar_mul(_G, s)
    rhs = _ed_point_add(r_pt, _ed_scalar_mul(a_pt, k))
    # Compare projective equality (x1*z2 == x2*z1 and y1*z2 == y2*z1)
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % _P == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % _P == 0


# ---------------------------------------------------------------------------
# RFC-002 Canonical JSON, Digest & Emitter Primitives
# ---------------------------------------------------------------------------
def canonical_json(value: Any) -> str:
    """RFC-002 deterministic canonical JSON: sorted keys, compact separators, UTF-8."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def compute_evaluations_commitment(evaluations: List[Any]) -> Tuple[str, int]:
    """Commit to a step's evaluations array in 64 bytes/step instead of per-eval envelopes."""
    return sha256_digest(canonical_json(evaluations)), len(evaluations)


def compute_hitl_approval_hash(
    approver_principal: str,
    run_id: str,
    step_id: str,
    tool_name: str,
    args_sha256: str,
) -> str:
    return sha256_digest(f"{approver_principal}|{run_id}|{step_id}|{tool_name}|{args_sha256}")


def emit_step(
    *,
    run_id: str,
    step_id: str,
    step_index: int,
    actor_principal: str,
    decision_type: str,
    args_obj: Any,
    seed: bytes,
    key_id: str,
    tool_name: Optional[str] = None,
    side_effect: Optional[str] = None,
    parent_step_hashes: Optional[List[str]] = None,
    prev_step_hash: Optional[str] = None,
    evaluations: Optional[List[Any]] = None,
    outcome_status: Optional[str] = None,
    hitl_approval: Optional[Dict[str, Any]] = None,
    timestamp: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Build and Ed25519-sign an ARS v1.2 (RFC-002) Decision Proof step record.
    Follows the RFC-002 omitted-optional-fields canonicalization rule: unset optional fields
    are omitted from the dict rather than serialized as null.
    """
    rec: Dict[str, Any] = {
        "schemaVersion": "1.2.0",
        "runId": run_id,
        "stepId": step_id,
        "stepIndex": step_index,
        "timestamp": timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z",
        "actorPrincipal": actor_principal,
        "decisionType": decision_type,
        "argsSha256": args_obj if isinstance(args_obj, str) and SHA256_RE.match(args_obj) else sha256_digest(canonical_json(args_obj)),
    }
    if parent_step_hashes is not None:
        rec["parentStepHashes"] = list(parent_step_hashes)
    else:
        rec["prevStepHash"] = prev_step_hash
    if tool_name is not None:
        rec["toolName"] = tool_name
    if side_effect is not None:
        rec["sideEffect"] = side_effect
    if evaluations is not None:
        ev_sha, ev_cnt = compute_evaluations_commitment(evaluations)
        rec["evaluationsSha256"] = ev_sha
        rec["evaluationCount"] = ev_cnt
    if outcome_status is not None:
        rec["outcomeStatus"] = outcome_status
    if hitl_approval is not None:
        rec["hitlApproval"] = hitl_approval

    payload = canonical_json(rec).encode("utf-8")
    sig_b64 = base64.b64encode(sign_ed25519(seed, payload)).decode("ascii")
    rec["signature"] = {"alg": "Ed25519", "keyId": key_id, "sig": sig_b64}
    return rec


def step_record_hash(record: Dict[str, Any]) -> str:
    """Digest of the full signed step record (used as parentStepHashes / prevStepHash input)."""
    return sha256_digest(canonical_json(record))


# ---------------------------------------------------------------------------
# RFC-002 2-Pass Parallel DAG & Ed25519/JWKS Verifier
# ---------------------------------------------------------------------------
def _parse_iso_ms(ts: Any) -> Optional[float]:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        s = ts.strip()
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        return datetime.fromisoformat(s).timestamp() * 1000.0
    except ValueError:
        return None


def load_jwks(jwks_path: str) -> Dict[str, bytes]:
    with open(jwks_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    keys = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(keys, list):
        raise ValueError("JWKS file must contain a 'keys' array.")
    by_kid: Dict[str, bytes] = {}
    for k in keys:
        if isinstance(k, dict) and k.get("kty") == "OKP" and k.get("crv") == "Ed25519" and k.get("x") and k.get("kid"):
            by_kid[str(k["kid"])] = _b64url_decode(str(k["x"]))
    return by_kid


def verify_proofs(
    records: List[Dict[str, Any]],
    jwks_by_kid: Optional[Dict[str, bytes]] = None,
    trace_label: str = "<memory>",
) -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []
    sigs_verified = 0

    if not records:
        return {
            "file": trace_label,
            "standard": "ARS-v1.2",
            "recordsVerified": 0,
            "runsVerified": 0,
            "runs": [],
            "signaturesVerified": 0,
            "cryptoVerified": bool(jwks_by_kid is not None),
            "valid": False,
            "errors": ["Trace contains zero decision proof records."],
            "warnings": [],
        }

    if jwks_by_kid is None:
        warnings.append("Cryptographic signatures were NOT verified (pass --jwks to verify Ed25519 signatures).")

    run_groups: Dict[str, Dict[str, Any]] = {}

    # Pass 1: Envelope validation, cryptographic signature verification, HITL checks & index construction
    for idx, rec in enumerate(records):
        label = f"Step #{idx} ({rec.get('stepId', 'unknown') if isinstance(rec, dict) else 'invalid'})"
        if not isinstance(rec, dict):
            errors.append(f"{label}: record must be a JSON object.")
            continue

        for req in ("schemaVersion", "runId", "stepId", "stepIndex", "timestamp", "actorPrincipal", "decisionType", "argsSha256", "signature"):
            if req not in rec or rec[req] is None:
                errors.append(f"{label}: missing required field '{req}'.")

        step_idx_val = rec.get("stepIndex")
        if not isinstance(step_idx_val, int) or isinstance(step_idx_val, bool) or step_idx_val < 0:
            errors.append(f"{label}: stepIndex must be a non-negative integer.")

        rec_ts_ms = _parse_iso_ms(rec.get("timestamp"))
        if rec_ts_ms is None:
            errors.append(f"{label}: timestamp must be a valid ISO-8601 date-time string.")

        if not SHA256_RE.match(str(rec.get("argsSha256") or "")):
            errors.append(f"{label}: argsSha256 must match sha256:<64 hex>.")

        if "evaluationsSha256" in rec and not SHA256_RE.match(str(rec.get("evaluationsSha256") or "")):
            errors.append(f"{label}: evaluationsSha256 must match sha256:<64 hex>.")
        if "evaluationCount" in rec and (not isinstance(rec["evaluationCount"], int) or isinstance(rec["evaluationCount"], bool) or rec["evaluationCount"] < 0):
            errors.append(f"{label}: evaluationCount must be a non-negative integer.")

        sig_obj = rec.get("signature")
        if isinstance(sig_obj, dict):
            alg = sig_obj.get("alg")
            kid = sig_obj.get("keyId")
            sig_b64 = sig_obj.get("sig")
            if alg not in ("Ed25519", "ES256") or not kid or not sig_b64:
                errors.append(f"{label}: signature requires alg (Ed25519|ES256), keyId, and sig.")
            elif jwks_by_kid is not None:
                if alg != "Ed25519":
                    errors.append(f"{label}: zero-dep Python verifier supports Ed25519 JWKS verification (got alg='{alg}').")
                elif str(kid) not in jwks_by_kid:
                    errors.append(f"{label}: unknown signature.keyId '{kid}' not found in JWKS (strict kid matching).")
                else:
                    unsigned = {k: v for k, v in rec.items() if k != "signature"}
                    payload = canonical_json(unsigned).encode("utf-8")
                    try:
                        sig_bytes = _b64_any_decode(str(sig_b64))
                    except Exception:
                        sig_bytes = b""
                    if verify_ed25519(jwks_by_kid[str(kid)], payload, sig_bytes):
                        sigs_verified += 1
                    else:
                        errors.append(f"{label}: Ed25519 cryptographic signature verification FAILED for keyId '{kid}'.")
        else:
            errors.append(f"{label}: signature must be an object.")

        run_id = rec.get("runId")
        step_id = rec.get("stepId")
        if isinstance(run_id, str) and run_id:
            grp = run_groups.setdefault(run_id, {"nodes": [], "by_hash": {}, "step_ids": set(), "is_dag": False})
            if step_id in grp["step_ids"]:
                errors.append(f"{label}: duplicate stepId '{step_id}' inside runId '{run_id}'.")
            grp["step_ids"].add(step_id)
            if isinstance(rec.get("parentStepHashes"), list):
                grp["is_dag"] = True
            rec_hash = step_record_hash(rec)
            node = {"rec": rec, "idx": idx, "label": label, "hash": rec_hash, "ts_ms": rec_ts_ms}
            grp["nodes"].append(node)
            grp["by_hash"][rec_hash] = node

        # HITL checks
        hitl = rec.get("hitlApproval")
        if isinstance(hitl, dict):
            approver = hitl.get("approverPrincipal")
            decision = hitl.get("decision")
            approved_at = hitl.get("approvedAt")
            approval_hash = str(hitl.get("approvalHash") or "")
            if not approver or decision not in ("approved", "rejected", "expired") or _parse_iso_ms(approved_at) is None or not SHA256_RE.match(approval_hash):
                errors.append(f"{label}: hitlApproval requires approverPrincipal, decision (approved|rejected|expired), valid ISO approvedAt, and sha256 approvalHash.")
            if rec.get("outcomeStatus") == "executed" and decision != "approved":
                errors.append(f"{label}: outcomeStatus='executed' despite hitlApproval.decision='{decision}' (must be 'approved').")
            raw_exp = hitl.get("expiresAt")
            if raw_exp is not None and raw_exp != "":
                exp_ms = _parse_iso_ms(raw_exp)
                if exp_ms is None:
                    errors.append(f"{label}: hitlApproval.expiresAt must be a valid ISO-8601 date-time string.")
                elif rec_ts_ms is not None and rec_ts_ms > exp_ms and rec.get("outcomeStatus") == "executed":
                    errors.append(f"{label}: executed after hitlApproval.expiresAt ({raw_exp}).")
            if approver and run_id and step_id and rec.get("argsSha256") and SHA256_RE.match(approval_hash):
                tool_name = rec.get("toolName")
                exp_v121 = compute_hitl_approval_hash(str(approver), str(run_id), str(step_id), str(tool_name), str(rec["argsSha256"])) if tool_name else None
                exp_legacy = sha256_digest(f"{approver}|{run_id}|{step_id}|{rec['argsSha256']}")
                if approval_hash not in (exp_v121, exp_legacy):
                    errors.append(f"{label}: hitlApproval.approvalHash does not match approverPrincipal|runId|stepId|[toolName|]argsSha256.")

    # Pass 2: Topology verification (DAG or strict linear chain)
    run_summaries: List[Dict[str, Any]] = []
    for run_id, grp in run_groups.items():
        nodes = grp["nodes"]
        by_hash = grp["by_hash"]
        if grp["is_dag"]:
            parent_edges: Dict[str, List[str]] = {}
            child_counts: Dict[str, int] = {}
            root_count = 0
            max_fan_in = 0

            for node in nodes:
                r = node["rec"]
                parents = r["parentStepHashes"] if isinstance(r.get("parentStepHashes"), list) else ([r["prevStepHash"]] if r.get("prevStepHash") else [])
                if len(parents) == 0:
                    root_count += 1
                    if r.get("prevStepHash") is not None:
                        errors.append(f"{node['label']}: DAG root must have prevStepHash=null or omitted.")
                    parent_edges[node["hash"]] = []
                    continue

                max_fan_in = max(max_fan_in, len(parents))
                resolved: List[str] = []
                for ph in parents:
                    if not SHA256_RE.match(str(ph or "")):
                        errors.append(f"{node['label']}: malformed DAG parentStepHash '{ph}'.")
                        continue
                    if ph == node["hash"]:
                        errors.append(f"{node['label']}: DAG self-cycle detected.")
                        continue
                    p_node = by_hash.get(ph)
                    if p_node is None:
                        errors.append(f"{node['label']}: DAG parentStepHash '{ph}' not found in runId '{run_id}'.")
                        continue
                    resolved.append(ph)
                    child_counts[ph] = child_counts.get(ph, 0) + 1
                parent_edges[node["hash"]] = resolved

            if root_count == 0:
                errors.append(f"Run '{run_id}': DAG has no root step (expected parentStepHashes=[]).")

            # 3-color DFS cycle detection
            color: Dict[str, int] = {}
            cycle_found = False

            def dfs(h: str) -> None:
                nonlocal cycle_found
                color[h] = 1
                for ph in parent_edges.get(h, []):
                    c = color.get(ph, 0)
                    if c == 1:
                        if not cycle_found:
                            errors.append(f"Run '{run_id}': cycle detected in parentStepHashes DAG.")
                            cycle_found = True
                        return
                    if c == 0:
                        dfs(ph)
                color[h] = 2

            for node in nodes:
                if color.get(node["hash"], 0) == 0:
                    dfs(node["hash"])

            max_fan_out = max(child_counts.values()) if child_counts else 0
            run_summaries.append({
                "runId": run_id,
                "topology": "dag",
                "steps": len(nodes),
                "roots": root_count,
                "maxFanOut": max_fan_out,
                "maxFanIn": max_fan_in,
            })
        else:
            last_idx: Optional[int] = None
            last_hash: Optional[str] = None
            for node in nodes:
                r = node["rec"]
                if last_hash is None:
                    if r.get("stepIndex") == 0 and r.get("prevStepHash") is not None:
                        errors.append(f"{node['label']}: stepIndex 0 must have prevStepHash=null.")
                else:
                    if last_idx is not None and r.get("stepIndex") != last_idx + 1:
                        errors.append(f"{node['label']}: non-monotonic stepIndex {r.get('stepIndex')} after {last_idx}.")
                    if r.get("prevStepHash") != last_hash:
                        errors.append(f"{node['label']}: hash chain mismatch (prevStepHash={r.get('prevStepHash')}, expected={last_hash}).")
                last_idx = r.get("stepIndex") if isinstance(r.get("stepIndex"), int) else last_idx
                last_hash = node["hash"]
            run_summaries.append({
                "runId": run_id,
                "topology": "linear",
                "steps": len(nodes),
                "roots": 1,
                "maxFanOut": 1,
                "maxFanIn": 1,
            })

    return {
        "file": trace_label,
        "standard": "ARS-v1.2",
        "recordsVerified": len(records),
        "runsVerified": len(run_groups),
        "runs": run_summaries,
        "signaturesVerified": sigs_verified if jwks_by_kid is not None else 0,
        "cryptoVerified": bool(jwks_by_kid is not None),
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
    }


def load_jsonl(path: str) -> List[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read().strip()
    if not raw:
        return []
    if raw.startswith("["):
        return json.loads(raw)
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def _run_self_test() -> int:
    seed, jwk = generate_ed25519_keypair("py-selftest-k1")
    jwks = {jwk["kid"]: _b64url_decode(jwk["x"])}

    s0 = emit_step(
        run_id="run-py-01",
        step_id="s0-plan",
        step_index=0,
        parent_step_hashes=[],
        actor_principal="oauth2:user:dev@aiagent.org",
        decision_type="tool-call",
        tool_name="plan_refund",
        side_effect="read-only",
        args_obj={"charge_id": "ch_01"},
        seed=seed,
        key_id=jwk["kid"],
        timestamp="2027-01-01T12:00:00.000Z",
    )
    h0 = step_record_hash(s0)
    s1a = emit_step(
        run_id="run-py-01",
        step_id="s1a-eval",
        step_index=1,
        parent_step_hashes=[h0],
        actor_principal="oauth2:user:dev@aiagent.org",
        decision_type="tool-call",
        tool_name="score_candidates",
        side_effect="read-only",
        args_obj={"k": 10},
        evaluations=[{"item": "c1", "passed": True, "score": 0.94}],
        seed=seed,
        key_id=jwk["kid"],
        timestamp="2027-01-01T12:00:00.200Z",
    )
    s1b = emit_step(
        run_id="run-py-01",
        step_id="s1b-ledger",
        step_index=1,
        parent_step_hashes=[h0],
        actor_principal="oauth2:user:dev@aiagent.org",
        decision_type="tool-call",
        tool_name="get_charge_refund_status",
        side_effect="read-only",
        args_obj={"charge_id": "ch_01"},
        seed=seed,
        key_id=jwk["kid"],
        timestamp="2027-01-01T12:00:00.250Z",
    )
    h1a, h1b = step_record_hash(s1a), step_record_hash(s1b)
    args2 = {"charge_id": "ch_01", "refund_request_id": "req_42", "amount_cents": 2500}
    a2_sha = sha256_digest(canonical_json(args2))
    s2 = emit_step(
        run_id="run-py-01",
        step_id="s2-refund",
        step_index=2,
        parent_step_hashes=[h1a, h1b],
        actor_principal="oauth2:user:dev@aiagent.org",
        decision_type="tool-call",
        tool_name="issue_stripe_refund",
        side_effect="non-idempotent-write",
        args_obj=args2,
        outcome_status="executed",
        hitl_approval={
            "approverPrincipal": "oidc:human:lead@aiagent.org",
            "decision": "approved",
            "approvedAt": "2027-01-01T12:00:00.800Z",
            "expiresAt": "2027-01-01T12:15:00.000Z",
            "approvalHash": compute_hitl_approval_hash("oidc:human:lead@aiagent.org", "run-py-01", "s2-refund", "issue_stripe_refund", a2_sha),
        },
        seed=seed,
        key_id=jwk["kid"],
        timestamp="2027-01-01T12:00:01.000Z",
    )
    # Flush s1b before s1a to verify out-of-order concurrent sibling handling
    res = verify_proofs([s0, s1b, s1a, s2], jwks, trace_label="self-test-dag")
    assert res["valid"] and res["cryptoVerified"] and res["signaturesVerified"] == 4, f"Self-test failed: {res}"
    print(json.dumps({"selfTest": "PASSED", "signaturesVerified": 4, "topology": res["runs"][0]}, indent=2))
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="aiagent.org ARS v1.2 (RFC-002) Python Reference Verifier & Emitter")
    parser.add_argument("--verify-proofs", dest="trace_path", help="Path to RFC-002 .jsonl or .json proof trace")
    parser.add_argument("--jwks", dest="jwks_path", help="Path to Ed25519 JWKS JSON file for cryptographic verification")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output")
    parser.add_argument("--self-test", action="store_true", dest="self_test", help="Run built-in Ed25519 DAG emitter+verifier self-test")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    if not args.trace_path:
        parser.print_help()
        return 2

    records = load_jsonl(args.trace_path)
    jwks = load_jwks(args.jwks_path) if args.jwks_path else None
    result = verify_proofs(records, jwks, trace_label=args.trace_path)

    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        status = "✅ PASSED" if result["valid"] else f"❌ FAILED ({len(result['errors'])} error(s))"
        print(f"ARS v1.2 Python Verifier — {args.trace_path}: {status} (records={result['recordsVerified']}, sigs={result['signaturesVerified']})")
        for err in result["errors"]:
            print(f"  ✖ {err}")
        for warn in result["warnings"]:
            print(f"  ⚠ {warn}")

    return 0 if result["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())

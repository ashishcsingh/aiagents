#!/usr/bin/env node
/**
 * aiagent.org — Zero-Install ARS v1.2 Manifest Validator, SARIF Auditor & Proof Chain Verifier
 *
 * Run anywhere with Node 18+ (no npm install required):
 *   curl -fsSL https://aiagent.org/cli/ars-check.mjs | node - agent.json --min-score 9
 *   node ars-check.mjs path/to/agent.json --min-score 9 --json
 *   node ars-check.mjs path/to/agent.json --sarif > ars-results.sarif
 *   node ars-check.mjs --verify-proofs trace.jsonl [--public-key pub.pem | --jwks keys.json] [--json]
 *
 * Specification: https://aiagent.org/standard/
 * JSON Schema:   https://aiagent.org/schemas/agent-v1.json
 * Proof Schema:  https://aiagent.org/schemas/decision-proof-v1.2.json
 */
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

const FACTORS = [
    { id: 'f01', roman: 'I', name: 'Verifiable Identity & OBO Scoping', url: 'https://aiagent.org/tutorials/agent-auth/' },
    { id: 'f02', roman: 'II', name: 'Ephemeral Micro-VM Sandboxing', url: 'https://aiagent.org/designs/code_sandbox/' },
    { id: 'f03', roman: 'III', name: 'Strict Typed Tool Contracts', url: 'https://aiagent.org/mcp/' },
    { id: 'f04', roman: 'IV', name: 'ACL-Trimmed Retrieval (Zero-Leakage RAG)', url: 'https://aiagent.org/designs/rbac_rag_search/' },
    { id: 'f05', roman: 'V', name: 'Dual-Boundary Guardrails', url: 'https://aiagent.org/designs/dual_llm_firewall/' },
    { id: 'f06', roman: 'VI', name: 'Bounded Loops & FinOps Circuit Breakers', url: 'https://aiagent.org/tools/llm-cost-calculator' },
    { id: 'f07', roman: 'VII', name: 'HITL Gates on State-Mutating Actions', url: 'https://aiagent.org/designs/hitl_loop/' },
    { id: 'f08', roman: 'VIII', name: 'Durable Checkpoints & Idempotency', url: 'https://aiagent.org/designs/durable_background_agent/' },
    { id: 'f09', roman: 'IX', name: 'Model-Agnostic Routing & Failover', url: 'https://aiagent.org/designs/ai_model_router_gateway/' },
    { id: 'f10', roman: 'X', name: 'OpenTelemetry Trajectory Observability', url: 'https://aiagent.org/designs/observability_pipeline/' },
    { id: 'f11', roman: 'XI', name: 'Golden-Dataset CI Evals Before Deploy', url: 'https://aiagent.org/designs/agent_eval_harness/' },
    { id: 'f12', roman: 'XII', name: 'Open Interoperability (MCP + A2A)', url: 'https://aiagent.org/designs/a2a_agent_mesh/' }
];

const SHA256_RE = /^sha256:[a-f0-9]{64}$/;
const MUTABLE_KEY_FIELD_RE = /^(amount|amount_cents|total|price|cost|fee|tax|discount|quantity|qty|count|reason|memo|note|description|message|summary|comment|timestamp|created_at|step_?id|attempt|retry)/i;
const DECISION_TYPES = new Set([
    'tool-call',
    'tool-retry-blocked',
    'model-call',
    'retrieval',
    'evaluation',
    'delegation',
    'hitl-requested',
    'hitl-resolved',
    'guardrail-blocked',
    'budget-halted',
    'final-response'
]);

function canonicalJson(value) {
    if (value === null || typeof value !== 'object') return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(v => (v === undefined ? 'null' : canonicalJson(v))).join(',')}]`;
    const keys = Object.keys(value).filter(k => value[k] !== undefined).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(',')}}`;
}

function sha256Hex(str) {
    return `sha256:${crypto.createHash('sha256').update(str, 'utf8').digest('hex')}`;
}

function loadVerificationKeys(pubKeyPath, jwksPath) {
    const keys = { singleKey: null, byKid: new Map(), unkeyedJwksFallback: null };
    if (pubKeyPath) {
        const pem = fs.readFileSync(path.resolve(process.cwd(), pubKeyPath), 'utf8');
        keys.singleKey = crypto.createPublicKey(pem);
    }
    if (jwksPath) {
        const raw = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), jwksPath), 'utf8'));
        const list = Array.isArray(raw?.keys) ? raw.keys : (Array.isArray(raw) ? raw : []);
        for (const jwk of list) {
            if (!jwk || !jwk.kty) continue;
            const keyObj = crypto.createPublicKey({ key: jwk, format: 'jwk' });
            if (jwk.kid) {
                keys.byKid.set(String(jwk.kid), keyObj);
            } else if (!keys.unkeyedJwksFallback) {
                keys.unkeyedJwksFallback = keyObj;
            }
        }
    }
    return keys;
}

function verifyRecordSignature(rec, keyStore) {
    const alg = rec?.signature?.alg;
    const keyId = rec?.signature?.keyId;
    const sigStr = String(rec?.signature?.sig || '');
    if (alg === 'HS256') {
        return { ok: false, reason: 'HS256 symmetric signatures cannot be verified with a public key (use Ed25519 or ES256).' };
    }
    let pubKey = null;
    if (keyStore.byKid.size > 0) {
        pubKey = keyId ? keyStore.byKid.get(String(keyId)) || null : null;
    } else {
        pubKey = keyStore.singleKey || keyStore.unkeyedJwksFallback;
    }
    if (!pubKey) {
        return { ok: false, reason: `no matching public key found for keyId="${keyId || ''}".` };
    }
    const unsigned = { ...rec };
    delete unsigned.signature;
    const payload = Buffer.from(canonicalJson(unsigned), 'utf8');
    const b64 = sigStr.replace(/-/g, '+').replace(/_/g, '/');
    const sigBuf = Buffer.from(b64, 'base64');
    try {
        const verified = alg === 'Ed25519'
            ? crypto.verify(null, payload, pubKey, sigBuf)
            : crypto.verify('sha256', payload, { key: pubKey, dsaEncoding: 'ieee-p1363' }, sigBuf) || crypto.verify('sha256', payload, pubKey, sigBuf);
        return verified ? { ok: true } : { ok: false, reason: `${alg} cryptographic signature verification FAILED.` };
    } catch (err) {
        return { ok: false, reason: `${alg} signature check error: ${err.message}` };
    }
}

function verifyProofTrace(tracePath, asJson, pubKeyPath = null, jwksPath = null) {
    const resolved = path.resolve(process.cwd(), tracePath);
    if (!fs.existsSync(resolved)) {
        console.error(`❌ Proof trace not found: ${resolved}`);
        process.exit(2);
    }

    let keyStore = null;
    if (pubKeyPath || jwksPath) {
        try {
            keyStore = loadVerificationKeys(pubKeyPath, jwksPath);
        } catch (err) {
            console.error(`❌ Failed to load verification key(s): ${err.message}`);
            process.exit(2);
        }
    }

    const raw = fs.readFileSync(resolved, 'utf8').trim();
    if (!raw) {
        console.error(`❌ Proof trace is empty: ${tracePath}`);
        process.exit(2);
    }

    let records;
    try {
        records = raw.startsWith('[')
            ? JSON.parse(raw)
            : raw.split(/\r?\n/).filter(l => l.trim()).map((line, i) => {
                try {
                    return JSON.parse(line);
                } catch (e) {
                    throw new Error(`Line ${i + 1}: ${e.message}`);
                }
            });
    } catch (err) {
        console.error(`❌ Invalid JSON/JSONL in ${tracePath}: ${err.message}`);
        process.exit(2);
    }

    if (!Array.isArray(records) || records.length === 0) {
        console.error('❌ Proof trace must contain at least one step record.');
        process.exit(2);
    }

    const errors = [];
    const warnings = [];
    const runGroups = new Map(); // runId -> { nodes: [], byHash: Map, seenStepIds: Set, isDag: boolean }
    let signaturesVerifiedCount = 0;

    if (!keyStore) {
        warnings.push('Cryptographic signatures were NOT verified (structural hash-chain & HITL binding check only). Pass --public-key <pub.pem> or --jwks <keys.json> to verify Ed25519/ES256 signatures.');
    }

    // Pass 1: Validate individual step envelopes, HITL bindings, optional Ed25519/ES256 signatures, and index graph nodes
    records.forEach((rec, idx) => {
        const label = `Record #${idx + 1} (${rec?.stepId || 'unknown-step'})`;
        const reqFields = ['schemaVersion', 'runId', 'stepId', 'timestamp', 'actorPrincipal', 'decisionType', 'argsSha256', 'signature'];
        for (const f of reqFields) {
            if (rec?.[f] === undefined || rec?.[f] === null || rec?.[f] === '') {
                errors.push(`${label}: missing required field "${f}".`);
            }
        }
        if (typeof rec?.stepIndex !== 'number' || !Number.isInteger(rec.stepIndex) || rec.stepIndex < 0) {
            errors.push(`${label}: "stepIndex" must be a non-negative integer.`);
        }
        if (rec?.decisionType && !DECISION_TYPES.has(rec.decisionType)) {
            errors.push(`${label}: unsupported decisionType "${rec.decisionType}".`);
        }
        if (rec?.argsSha256 && !SHA256_RE.test(String(rec.argsSha256))) {
            errors.push(`${label}: argsSha256 must match sha256:<64 hex chars>.`);
        }
        if (rec?.preconditionCheckSha256 && !SHA256_RE.test(String(rec.preconditionCheckSha256))) {
            errors.push(`${label}: preconditionCheckSha256 must match sha256:<64 hex chars>.`);
        }
        if (rec?.policyDigestSha256 && !SHA256_RE.test(String(rec.policyDigestSha256))) {
            errors.push(`${label}: policyDigestSha256 must match sha256:<64 hex chars>.`);
        }
        if (rec?.evaluationsSha256 && !SHA256_RE.test(String(rec.evaluationsSha256))) {
            errors.push(`${label}: evaluationsSha256 must match sha256:<64 hex chars>.`);
        }
        if (rec?.evaluationCount !== undefined) {
            if (typeof rec.evaluationCount !== 'number' || !Number.isInteger(rec.evaluationCount) || rec.evaluationCount < 0) {
                errors.push(`${label}: evaluationCount must be a non-negative integer.`);
            } else if (rec.evaluationCount > 0 && !rec.evaluationsSha256) {
                warnings.push(`${label}: evaluationCount=${rec.evaluationCount} declared without evaluationsSha256 commitment.`);
            }
        }
        const sigFormatOk = Boolean(rec?.signature && ['Ed25519', 'ES256', 'HS256'].includes(rec.signature.alg) && rec.signature.keyId && String(rec.signature.sig || '').length >= 32);
        if (!sigFormatOk) {
            errors.push(`${label}: signature requires valid alg (Ed25519|ES256|HS256), keyId, and sig (>=32 chars).`);
        } else if (keyStore) {
            const sigRes = verifyRecordSignature(rec, keyStore);
            if (!sigRes.ok) {
                errors.push(`${label}: ${sigRes.reason}`);
            } else {
                signaturesVerifiedCount++;
            }
        }

        const recTsMs = rec?.timestamp ? Date.parse(rec.timestamp) : NaN;
        if (rec?.timestamp && Number.isNaN(recTsMs)) {
            errors.push(`${label}: invalid RFC 3339 timestamp "${rec.timestamp}".`);
        }

        if (rec?.runId && typeof rec?.stepIndex === 'number') {
            let group = runGroups.get(rec.runId);
            if (!group) {
                group = { nodes: [], byHash: new Map(), seenStepIds: new Set(), isDag: false };
                runGroups.set(rec.runId, group);
            }
            if (rec.stepId) {
                if (group.seenStepIds.has(rec.stepId)) {
                    errors.push(`${label}: duplicate stepId "${rec.stepId}" inside runId "${rec.runId}".`);
                } else {
                    group.seenStepIds.add(rec.stepId);
                }
            }
            if (Array.isArray(rec.parentStepHashes)) {
                group.isDag = true;
            }
            const recHash = sha256Hex(canonicalJson(rec));
            const node = { rec, idx, label, hash: recHash, tsMs: recTsMs };
            group.nodes.push(node);
            group.byHash.set(recHash, node);
        }

        // HITL anti-replay, expiry, decision-state & separation-of-duties checks
        if (rec?.hitlApproval) {
            const h = rec.hitlApproval;
            if (!h.approverPrincipal || !h.decision || !h.approvedAt || !SHA256_RE.test(String(h.approvalHash || ''))) {
                errors.push(`${label}: hitlApproval requires approverPrincipal, decision, approvedAt, and sha256 approvalHash.`);
            }
            if (rec.outcomeStatus === 'executed' && h.decision !== 'approved') {
                errors.push(`${label}: step has outcomeStatus="executed" despite hitlApproval.decision="${h.decision}" (must be "approved").`);
            }
            const approvedMs = h.approvedAt ? Date.parse(h.approvedAt) : NaN;
            if (!Number.isNaN(approvedMs) && !Number.isNaN(recTsMs) && approvedMs > recTsMs) {
                warnings.push(`${label}: hitlApproval.approvedAt (${h.approvedAt}) is later than step timestamp (${rec.timestamp}).`);
            }
            if (h.expiresAt) {
                const expMs = Date.parse(h.expiresAt);
                if (!Number.isNaN(expMs) && !Number.isNaN(recTsMs) && recTsMs > expMs && rec.outcomeStatus === 'executed') {
                    errors.push(`${label}: executed after hitlApproval.expiresAt (${h.expiresAt}).`);
                }
            }
            if (h.approverPrincipal && rec.actorPrincipal && h.approverPrincipal === rec.actorPrincipal) {
                warnings.push(`${label}: approverPrincipal equals actorPrincipal (consider independent reviewer for mutating actions).`);
            }
            if (h.approverPrincipal && rec.runId && rec.stepId && rec.argsSha256 && SHA256_RE.test(String(h.approvalHash || ''))) {
                const expectedV121 = rec.toolName
                    ? sha256Hex(`${h.approverPrincipal}|${rec.runId}|${rec.stepId}|${rec.toolName}|${rec.argsSha256}`)
                    : null;
                const expectedLegacy = sha256Hex(`${h.approverPrincipal}|${rec.runId}|${rec.stepId}|${rec.argsSha256}`);
                if (h.approvalHash !== expectedV121 && h.approvalHash !== expectedLegacy) {
                    warnings.push(`${label}: approvalHash uses custom binding (canonical formula: sha256(approverPrincipal|runId|stepId|toolName|argsSha256)).`);
                }
            }
        } else if (rec?.decisionType === 'tool-call' && rec?.sideEffect === 'non-idempotent-write') {
            warnings.push(`${label}: non-idempotent-write tool "${rec.toolName || 'unknown'}" executed without hitlApproval attestation.`);
        }
    });

    // Pass 2: Topology verification per runId (true parallel fan-out/fan-in DAG OR strict linear chain)
    const runSummaries = [];
    for (const [runId, group] of runGroups.entries()) {
        if (group.isDag) {
            const parentEdges = new Map(); // node.hash -> parentHash[]
            const childCounts = new Map(); // parentHash -> fan-out count
            let rootCount = 0;
            let maxFanIn = 0;

            for (const node of group.nodes) {
                const r = node.rec;
                const hasParentsArr = Array.isArray(r.parentStepHashes);
                const parents = hasParentsArr
                    ? r.parentStepHashes
                    : (r.prevStepHash ? [r.prevStepHash] : []);

                if (parents.length === 0) {
                    rootCount++;
                    if (r.prevStepHash !== null && r.prevStepHash !== undefined) {
                        errors.push(`${node.label}: DAG root step must have prevStepHash=null (or omit prevStepHash) when parentStepHashes is empty.`);
                    }
                    parentEdges.set(node.hash, []);
                    continue;
                }

                maxFanIn = Math.max(maxFanIn, parents.length);
                const seenParentsOnNode = new Set();
                const resolvedParents = [];
                for (const ph of parents) {
                    if (!SHA256_RE.test(String(ph || ''))) {
                        errors.push(`${node.label}: malformed DAG parentStepHash "${ph}".`);
                        continue;
                    }
                    if (ph === node.hash) {
                        errors.push(`${node.label}: DAG self-cycle detected (step references its own hash).`);
                        continue;
                    }
                    if (seenParentsOnNode.has(ph)) {
                        warnings.push(`${node.label}: duplicate parentStepHash "${ph.slice(0, 22)}..." listed on the same step.`);
                    }
                    seenParentsOnNode.add(ph);
                    const pNode = group.byHash.get(ph);
                    if (!pNode) {
                        errors.push(`${node.label}: DAG parentStepHash "${ph}" does not match any step record in runId "${runId}" (hash input is canonical JSON of the full parent record).`);
                        continue;
                    }
                    resolvedParents.push(ph);
                    childCounts.set(ph, (childCounts.get(ph) || 0) + 1);
                    if (!Number.isNaN(node.tsMs) && !Number.isNaN(pNode.tsMs) && node.tsMs < pNode.tsMs) {
                        warnings.push(`${node.label}: timestamp (${r.timestamp}) precedes its causal parent ${pNode.rec.stepId} (${pNode.rec.timestamp}).`);
                    }
                    if (r.stepIndex < pNode.rec.stepIndex) {
                        warnings.push(`${node.label}: stepIndex (${r.stepIndex}) is smaller than causal parent ${pNode.rec.stepId} (${pNode.rec.stepIndex}).`);
                    }
                }
                parentEdges.set(node.hash, resolvedParents);
            }

            if (rootCount === 0) {
                errors.push(`Run "${runId}": DAG has no root step (expected at least one step with parentStepHashes=[] or prevStepHash=null).`);
            }

            // 3-color DFS cycle detection across parent edges
            const color = new Map(); // 0=unvisited, 1=visiting, 2=visited
            let cycleReported = false;
            const dfs = (h) => {
                color.set(h, 1);
                for (const ph of (parentEdges.get(h) || [])) {
                    const c = color.get(ph) || 0;
                    if (c === 1) {
                        if (!cycleReported) {
                            errors.push(`Run "${runId}": cycle detected in parentStepHashes DAG (graph must be acyclic).`);
                            cycleReported = true;
                        }
                        return;
                    }
                    if (c === 0) dfs(ph);
                }
                color.set(h, 2);
            };
            for (const node of group.nodes) {
                if ((color.get(node.hash) || 0) === 0) dfs(node.hash);
            }

            const maxFanOut = childCounts.size ? Math.max(...childCounts.values()) : 0;
            runSummaries.push({ runId, topology: 'dag', steps: group.nodes.length, roots: rootCount, maxFanOut, maxFanIn });
        } else {
            let lastIndex = null;
            let lastHash = null;
            let lastTsMs = NaN;
            for (const node of group.nodes) {
                const r = node.rec;
                if (lastHash === null) {
                    if (r.stepIndex !== 0) {
                        warnings.push(`${node.label}: first seen record for runId "${runId}" has stepIndex=${r.stepIndex} (expected 0 for full run chain).`);
                    } else if (r.prevStepHash !== null && r.prevStepHash !== undefined) {
                        errors.push(`${node.label}: stepIndex 0 must have prevStepHash=null.`);
                    }
                } else {
                    if (r.stepIndex !== lastIndex + 1) {
                        errors.push(`${node.label}: non-monotonic stepIndex ${r.stepIndex} after ${lastIndex} (for parallel fan-out siblings, use parentStepHashes[] DAG format).`);
                    }
                    if (!Number.isNaN(node.tsMs) && !Number.isNaN(lastTsMs) && node.tsMs < lastTsMs) {
                        warnings.push(`${node.label}: timestamp (${r.timestamp}) regressed earlier than previous step in runId "${runId}".`);
                    }
                    if (!SHA256_RE.test(String(r.prevStepHash || ''))) {
                        errors.push(`${node.label}: missing or malformed prevStepHash (or parentStepHashes[]) for chained stepIndex ${r.stepIndex}.`);
                    } else if (r.prevStepHash !== lastHash) {
                        errors.push(`${node.label}: hash chain mismatch (prevStepHash=${r.prevStepHash}, expected=${lastHash}).`);
                    }
                }
                lastIndex = r.stepIndex;
                lastHash = node.hash;
                if (!Number.isNaN(node.tsMs)) lastTsMs = node.tsMs;
            }
            runSummaries.push({ runId, topology: 'linear', steps: group.nodes.length, roots: 1, maxFanOut: 1, maxFanIn: 1 });
        }
    }

    const summary = {
        file: tracePath,
        standard: 'ARS-v1.2',
        recordsVerified: records.length,
        runsVerified: runGroups.size,
        runs: runSummaries,
        signaturesVerified: keyStore ? signaturesVerifiedCount : 0,
        cryptoVerified: Boolean(keyStore),
        valid: errors.length === 0,
        errors,
        warnings
    };

    if (asJson) {
        console.log(JSON.stringify(summary, null, 2));
    } else {
        const topoLabel = runSummaries.map(r => `${r.runId}:${r.topology}${r.topology === 'dag' ? `(fanOut=${r.maxFanOut},fanIn=${r.maxFanIn})` : ''}`).join(', ');
        console.log(`\n🔐 aiagent.org ARS v1.2 Decision Proof Verifier — ${tracePath}`);
        console.log('─'.repeat(68));
        console.log(`Records Checked: ${records.length} across ${runGroups.size} run(s) [${topoLabel}]`);
        console.log(`Crypto Signatures Verified: ${keyStore ? `${signaturesVerifiedCount}/${records.length}` : 'skipped (pass --public-key or --jwks)'}`);
        if (errors.length === 0) {
            console.log(keyStore
                ? '✅ Cryptographic signatures, hash-chain/DAG continuity, and HITL bindings PASSED.'
                : '✅ Structural hash-chain/DAG continuity and HITL bindings PASSED.');
        } else {
            console.log(`\n🚨 Verification Errors (${errors.length}):`);
            errors.forEach(e => console.log(`   - ${e}`));
        }
        if (warnings.length > 0) {
            console.log(`\n⚠️  Warnings (${warnings.length}):`);
            warnings.forEach(w => console.log(`   - ${w}`));
        }
        console.log('─'.repeat(68) + '\n');
    }

    process.exit(errors.length === 0 ? 0 : 1);
}

const args = process.argv.slice(2);
const asJson = args.includes('--json');
const asSarif = args.includes('--sarif');
const proofIdx = args.indexOf('--verify-proofs');
if (proofIdx !== -1) {
    const traceFile = args[proofIdx + 1];
    if (!traceFile) {
        console.error('❌ Usage: node ars-check.mjs --verify-proofs <trace.jsonl> [--public-key pub.pem | --jwks keys.json] [--json]');
        process.exit(2);
    }
    const pubIdx = args.indexOf('--public-key');
    const jwksIdx = args.indexOf('--jwks');
    verifyProofTrace(traceFile, asJson, pubIdx !== -1 ? args[pubIdx + 1] : null, jwksIdx !== -1 ? args[jwksIdx + 1] : null);
}

const minIdx = args.indexOf('--min-score');
const minScore = minIdx !== -1 ? Number(args[minIdx + 1] || 0) : 0;
const fileArg = args.find(a => !a.startsWith('--') && (minIdx === -1 || a !== args[minIdx + 1])) || 'agent.json';
const resolved = path.resolve(process.cwd(), fileArg);

if (!fs.existsSync(resolved)) {
    console.error(`❌ Manifest not found: ${resolved}`);
    console.error('   Generate a starter agent.json at https://aiagent.org/standard/#readiness-grader');
    process.exit(2);
}

let m;
try {
    m = JSON.parse(fs.readFileSync(resolved, 'utf8'));
} catch (err) {
    console.error(`❌ Invalid JSON in ${fileArg}: ${err.message}`);
    process.exit(2);
}

const schemaErrors = [];
const toolRetryViolations = [];
const decisionProofViolations = [];
const replanWarnings = [];
const hardeningWarnings = [];
for (const req of ['id', 'name', 'version', 'runtime', 'safety']) {
    if (!m[req]) schemaErrors.push(`Missing required top-level field: "${req}"`);
}
if (m.id && !/^[a-z0-9][a-z0-9-_]{1,63}$/.test(String(m.id))) {
    schemaErrors.push(`Invalid "id": "${m.id}" (must match ^[a-z0-9][a-z0-9-_]{1,63}$)`);
}
if (m.runtime?.idempotencyKeys === true && m.runtime?.idempotencyKeyStrategy === 'none') {
    toolRetryViolations.push('Contradictory runtime config: idempotencyKeys=true cannot be paired with idempotencyKeyStrategy="none".');
}
let hasMutatingOrHitlTool = false;
if (Array.isArray(m.tools)) {
    for (const t of m.tools) {
        const tName = t?.name || 'unnamed_tool';
        const isNonIdempotent = t?.idempotent === false || t?.sideEffect === 'non-idempotent-write';
        if (isNonIdempotent || t?.requiresHitl) hasMutatingOrHitlTool = true;
        if (t?.sideEffect === 'non-idempotent-write' && t?.idempotent === true) {
            toolRetryViolations.push(`Tool "${tName}" declares contradictory sideEffect="non-idempotent-write" with idempotent=true.`);
        }
        if (isNonIdempotent && t?.retryPolicy === 'safe-exponential') {
            toolRetryViolations.push(`Tool "${tName}" is non-idempotent but configured with retryPolicy="safe-exponential" (use "never-auto-retry" or "idempotency-key-required").`);
        }
        if (t?.sideEffect === 'non-idempotent-write' && !t?.requiresHitl && t?.retryPolicy !== 'idempotency-key-required' && t?.retryPolicy !== 'never-auto-retry') {
            toolRetryViolations.push(`Tool "${tName}" is a non-idempotent-write without requiresHitl=true or safe retryPolicy.`);
        }
        if (t?.retryPolicy === 'never-auto-retry' && Number(t?.maxRetriesPerStep) > 0) {
            toolRetryViolations.push(`Tool "${tName}" declares contradictory retryPolicy="never-auto-retry" with maxRetriesPerStep=${t.maxRetriesPerStep} (must be 0).`);
        }
        if (isNonIdempotent && t?.idempotencyKeyOrigin === 'agent-minted') {
            toolRetryViolations.push(`Tool "${tName}" uses idempotencyKeyOrigin="agent-minted" — if the LLM or retry loop mints its own request ID, a re-plan or run restart mints a new UUID and triggers a duplicate write. Source IDs from "upstream-caller-record" (ticket/booking/return record).`);
        }
        if (Number(t?.maxRetriesPerStep) > 3) {
            replanWarnings.push(`Tool "${tName}" sets maxRetriesPerStep=${t.maxRetriesPerStep} — each retry resends growing conversation history and amplifies token spend (prefer <= 3).`);
        }
        const keyFields = Array.isArray(t?.idempotencyKeyFields) ? t.idempotencyKeyFields : [];
        const hasKeyFields = keyFields.length > 0;
        if (isNonIdempotent && !hasKeyFields && m.runtime?.idempotencyKeyStrategy === 'run-step-args-hash') {
            replanWarnings.push(`Tool "${tName}" relies on run-step-args-hash without idempotencyKeyFields — catches transport retries, but an LLM re-plan on step N+1 with reworded arguments generates a new key. Prefer strategy="business-entity-key" + immutable idempotencyKeyFields (e.g. ["charge_id", "refund_request_id"]).`);
        }
        const mutableFields = keyFields.filter(f => MUTABLE_KEY_FIELD_RE.test(String(f || '')));
        if (mutableFields.length > 0) {
            replanWarnings.push(`Tool "${tName}" includes mutable/computed field(s) [${mutableFields.join(', ')}] in idempotencyKeyFields — if an LLM re-plan recalculates an amount/fee/reason, the key changes and causes a duplicate write. Bind immutable IDs only (e.g. ["charge_id", "refund_request_id"]) and verify upstream provider state.`);
        }
        if (t?.sideEffect === 'non-idempotent-write' && hasKeyFields && !t?.idempotencyKeyOrigin) {
            replanWarnings.push(`Tool "${tName}" declares idempotencyKeyFields without idempotencyKeyOrigin ("upstream-caller-record" or "gateway-derived") — confirm key IDs come from an immutable caller record and are never minted by the LLM.`);
        }
        if (t?.sideEffect === 'non-idempotent-write' && t?.gatewayEnforced === false) {
            replanWarnings.push(`Tool "${tName}" sets gatewayEnforced=false — enforce retry stripping and Idempotency-Key requirements at the MCP gateway/proxy layer rather than relying solely on manifest self-attestation.`);
        }
        if (t?.sideEffect === 'non-idempotent-write' && (!t?.preconditionCheck || t.preconditionCheck === 'none')) {
            replanWarnings.push(`Tool "${tName}" is a non-idempotent-write without preconditionCheck ("read-provider-state", "etag-cas", or "db-unique-constraint") — idempotency keys alone do not guard against recalculated amounts or expired key windows; read authoritative provider state (e.g. amount_refunded) before mutating.`);
        }
    }
}
if (String(m.schemaVersion || '') === '1.2.0' && hasMutatingOrHitlTool) {
    const dp = m.observability?.decisionProof;
    if (!dp?.enabled) {
        decisionProofViolations.push('ARS v1.2 requires observability.decisionProof.enabled=true when declaring non-idempotent-write or requiresHitl tools.');
    } else {
        if (dp.bindHitlToArgsHash !== true) {
            decisionProofViolations.push('ARS v1.2 requires observability.decisionProof.bindHitlToArgsHash=true to prevent post-approval argument drift.');
        }
        if (!['Ed25519', 'ES256'].includes(String(dp.signingAlgorithm || ''))) {
            decisionProofViolations.push('ARS v1.2 requires asymmetric signingAlgorithm ("Ed25519" or "ES256") for production decision proofs.');
        }
    }
}
if (Array.isArray(m.protocols?.mcpServers)) {
    for (const srv of m.protocols.mcpServers) {
        if (srv?.transport === 'streamable-http' && !SHA256_RE.test(String(srv?.schemaSha256 || ''))) {
            hardeningWarnings.push(`Remote MCP server "${srv?.name || 'unnamed'}" lacks schemaSha256 pin (OWASP ASI04 rug-pull protection).`);
        }
        if (srv?.transport === 'streamable-http' && srv?.oauthResourceIndicator === false) {
            hardeningWarnings.push(`Remote MCP server "${srv?.name || 'unnamed'}" disables oauthResourceIndicator (RFC 8707 audience binding prevents confused-deputy token replay).`);
        }
    }
}
if (m.runtime?.egressPolicy === 'unrestricted') {
    hardeningWarnings.push('runtime.egressPolicy="unrestricted" allows arbitrary outbound exfiltration on prompt injection (prefer "default-deny-allowlist" or "vpc-isolated").');
}
if (m.runtime?.egressPolicy === 'default-deny-allowlist') {
    const doms = Array.isArray(m.runtime?.allowedEgressDomains) ? m.runtime.allowedEgressDomains : [];
    if (doms.length === 0 || doms.some(d => String(d).trim() === '*')) {
        hardeningWarnings.push('runtime.egressPolicy="default-deny-allowlist" requires explicit non-wildcard runtime.allowedEgressDomains[].');
    }
}
if (m.runtime?.blockPrivateIpAndImds === false) {
    hardeningWarnings.push('runtime.blockPrivateIpAndImds=false exposes cloud metadata (169.254.169.254) and internal RFC 1918 networks to SSRF (OWASP ASI05).');
}
if (m.memory?.persistent === true) {
    if (m.memory.provenanceTagging !== true || m.memory.sanitizeOnWrite !== true) {
        hardeningWarnings.push('memory.persistent=true without provenanceTagging=true and sanitizeOnWrite=true risks persistent memory poisoning (OWASP ASI06 / MITRE ATLAS AML.T0080).');
    }
    if (m.memory.tenantIsolation === 'none') {
        hardeningWarnings.push('memory.persistent=true with tenantIsolation="none" risks cross-tenant context leakage (use "hard-namespace-rls").');
    }
}
if (m.safety?.secretsInjection === 'static-env') {
    hardeningWarnings.push('safety.secretsInjection="static-env" exposes plaintext credentials inside sandbox env vars (prefer "proxy-jit-vault" so the LLM never sees raw secrets).');
}
if (m.safety && (m.safety.killSwitchMechanism === 'none' || (m.safety.dedicatedWorkloadIdentity === false))) {
    hardeningWarnings.push('Agent lacks a dedicated workload identity or out-of-band killSwitchMechanism (NIST CAISI / OpenSSF containment).');
}
if (m.protocols?.a2aAgentCard && (m.safety?.maxDelegationDepth === undefined || m.safety?.scopeAttenuation !== 'strict-subset')) {
    hardeningWarnings.push('A2A delegation enabled without safety.maxDelegationDepth and scopeAttenuation="strict-subset" (CSA MAESTRO blast-radius cap).');
}
if (m.protocols?.a2aAgentCard && m.protocols?.a2aCardSignedJws === false) {
    hardeningWarnings.push('A2A AgentCard published without RFC 7515 JWS signature (a2aCardSignedJws=false risks discovery spoofing / OWASP ASI07).');
}
if (['confidential', 'regulated'].includes(String(m.governance?.dataClassification || '')) && m.observability?.capturePromptContent === true) {
    hardeningWarnings.push('observability.capturePromptContent=true on confidential/regulated data classification risks PII leakage into trace backends.');
}
if (['confidential', 'regulated'].includes(String(m.governance?.dataClassification || '')) && m.governance?.piiRedactionBeforeLlm === false) {
    hardeningWarnings.push('governance.piiRedactionBeforeLlm is disabled for confidential/regulated data classification.');
}
if (Number(m.safety?.tokenTtlSeconds) > 3600) {
    hardeningWarnings.push(`safety.tokenTtlSeconds=${m.safety.tokenTtlSeconds} exceeds 3600s — prefer short-lived (<=900–3600s) delegated agent tokens.`);
}
if (m.observability?.evalGovernance) {
    const eg = m.observability.evalGovernance;
    if (eg.independentEvaluator === false) {
        hardeningWarnings.push('observability.evalGovernance.independentEvaluator=false — never let the builder agent grade itself; use a separate evaluator or deterministic oracle.');
    }
    if (eg.mutationTestGate === false) {
        hardeningWarnings.push('observability.evalGovernance.mutationTestGate=false — a check that has never been verified to go red against a seeded failure proves little.');
    }
    if (eg.tieEvidenceToCommitSha === false) {
        hardeningWarnings.push('observability.evalGovernance.tieEvidenceToCommitSha=false — passing eval evidence should expire automatically when code or prompts change.');
    }
    if (eg.bindEvalRunId === false) {
        hardeningWarnings.push('observability.evalGovernance.bindEvalRunId=false — bind passing eval grades to an immutable independent evaluator run ID so the builder cannot self-certify.');
    }
}

const checks = {
    f01: Boolean(m.safety?.identityAuth && m.safety.identityAuth !== 'none'),
    f02: ['firecracker-microvm', 'gvisor', 'wasm', 'wasm-pyodide', 'docker-rootless'].includes(String(m.runtime?.isolation || '').toLowerCase()),
    f03: Boolean(m.$schema || (Array.isArray(m.protocols?.mcpServers) && m.protocols.mcpServers.length > 0) || (Array.isArray(m.tools) && m.tools.length > 0)),
    f04: Boolean(m.safety?.aclTrimmedRag),
    f05: Boolean(m.safety?.dualGuardrails),
    f06: Number(m.safety?.maxSteps) > 0 && Number(m.safety?.maxCostUsdPerRun) > 0,
    f07: Boolean(m.safety?.hitlMutatingActions),
    f08: Boolean(m.runtime?.checkpointing && m.runtime?.idempotencyKeys && toolRetryViolations.length === 0),
    f09: Array.isArray(m.models?.fallback) && m.models.fallback.length > 0,
    f10: Boolean(m.observability?.opentelemetry && decisionProofViolations.length === 0),
    f11: Number(m.observability?.minGoldenPassRatePct) >= 80,
    f12: Boolean(m.protocols?.mcp || m.protocols?.a2a || m.protocols?.a2aAgentCard || (Array.isArray(m.protocols?.mcpServers) && m.protocols.mcpServers.length > 0) || ['ARS-v1.0', 'ARS-v1.1', 'ARS-v1.2'].includes(m.standardCompliance?.standard))
};

const results = FACTORS.map(f => ({ ...f, pass: Boolean(checks[f.id]) }));
const score = results.filter(r => r.pass).length;
const tier = score === 12 ? 'Enterprise Certified' : score >= 9 ? 'Production Ready' : score >= 6 ? 'Staging Hardened' : 'Prototype';
const badgeSlug = score === 12 ? 'gold' : score >= 9 ? 'silver' : score >= 6 ? 'bronze' : 'compliant';
const badgeMd = `[![aiagent.org ARS v1.2 (${score}/12 ${tier})](https://aiagent.org/badges/ars-v1-${badgeSlug}.svg)](https://aiagent.org/standard/)`;

function buildSarifReport() {
    const rules = [
        ...FACTORS.map(f => ({
            id: `ARS-${f.id.toUpperCase()}`,
            name: f.name.replace(/[^A-Za-z0-9]/g, ''),
            shortDescription: { text: `ARS v1.2 Factor ${f.roman}: ${f.name}` },
            helpUri: f.url
        })),
        { id: 'ARS-RETRY-SAFETY', name: 'NonIdempotentRetrySafety', shortDescription: { text: 'Non-idempotent tool must not auto-retry safely without idempotency contract' }, helpUri: 'https://aiagent.org/standard/#whats-new-v12' },
        { id: 'ARS-DECISION-PROOF', name: 'SignedDecisionProofRequired', shortDescription: { text: 'ARS v1.2 requires signed per-step decision proofs & HITL args-hash binding for mutating tools' }, helpUri: 'https://aiagent.org/schemas/decision-proof-v1.2.json' },
        { id: 'ARS-REPLAN-KEY', name: 'BusinessEntityIdempotencyKey', shortDescription: { text: 'Non-idempotent write should bind idempotencyKeyFields to survive LLM re-plans' }, helpUri: 'https://aiagent.org/standard/#whats-new-v12' },
        { id: 'ARS-HARDENING', name: 'EnterpriseHardeningAdvisory', shortDescription: { text: 'MCP SHA-256 pinning, kill switch, delegation depth, or data governance advisory' }, helpUri: 'https://aiagent.org/standard/owasp-agentic' },
        { id: 'ARS-SCHEMA', name: 'ManifestSchemaError', shortDescription: { text: 'Required agent.json manifest field missing or invalid' }, helpUri: 'https://aiagent.org/schemas/agent-v1.json' }
    ];
    const loc = [{ physicalLocation: { artifactLocation: { uri: fileArg }, region: { startLine: 1 } } }];
    const sarifResults = [];
    for (const r of results) {
        if (!r.pass) {
            sarifResults.push({ ruleId: `ARS-${r.id.toUpperCase()}`, level: 'warning', message: { text: `Missing ARS v1.2 Factor ${r.roman} (${r.name}). Remediation: ${r.url}` }, locations: loc });
        }
    }
    for (const e of toolRetryViolations) {
        sarifResults.push({ ruleId: 'ARS-RETRY-SAFETY', level: 'error', message: { text: e }, locations: loc });
    }
    for (const e of decisionProofViolations) {
        sarifResults.push({ ruleId: 'ARS-DECISION-PROOF', level: 'error', message: { text: e }, locations: loc });
    }
    for (const e of schemaErrors) {
        sarifResults.push({ ruleId: 'ARS-SCHEMA', level: 'error', message: { text: e }, locations: loc });
    }
    for (const w of replanWarnings) {
        sarifResults.push({ ruleId: 'ARS-REPLAN-KEY', level: 'note', message: { text: w }, locations: loc });
    }
    for (const w of hardeningWarnings) {
        sarifResults.push({ ruleId: 'ARS-HARDENING', level: 'warning', message: { text: w }, locations: loc });
    }
    return {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [{
            tool: {
                driver: {
                    name: 'aiagent.org ARS v1.2 Auditor',
                    version: '1.2.0',
                    informationUri: 'https://aiagent.org/standard/',
                    rules
                }
            },
            results: sarifResults
        }]
    };
}

if (asSarif) {
    console.log(JSON.stringify(buildSarifReport(), null, 2));
} else if (asJson) {
    console.log(JSON.stringify({ file: fileArg, standard: 'ARS-v1.2', score, maxScore: 12, tier, schemaErrors, toolRetryViolations, decisionProofViolations, replanWarnings, hardeningWarnings, results, badgeMarkdown: badgeMd }, null, 2));
} else {
    console.log(`\n🏛️  aiagent.org ARS v1.2 Audit — ${m.name || fileArg} (${m.id || 'no-id'})`);
    console.log('─'.repeat(68));
    for (const r of results) {
        const icon = r.pass ? '✅' : '❌';
        const suffix = r.pass ? '' : `  → Fix: ${r.url}`;
        console.log(`${icon} Factor ${r.roman.padEnd(4)} ${r.name}${suffix}`);
    }
    if (toolRetryViolations.length) {
        console.log('\n🚨 Non-Idempotent Tool Retry Violations:');
        toolRetryViolations.forEach(e => console.log(`   - ${e}`));
    }
    if (decisionProofViolations.length) {
        console.log('\n🔐 ARS v1.2 Decision Proof Violations:');
        decisionProofViolations.forEach(e => console.log(`   - ${e}`));
    }
    if (replanWarnings.length) {
        console.log('\n💡 Re-Plan Idempotency Recommendations:');
        replanWarnings.forEach(w => console.log(`   - ${w}`));
    }
    if (hardeningWarnings.length) {
        console.log('\n🛡️  Enterprise Hardening Advisories (NIST / MAESTRO / SLSA / EU AI Act):');
        hardeningWarnings.forEach(w => console.log(`   - ${w}`));
    }
    if (schemaErrors.length) {
        console.log('\n⚠️  Schema Errors:');
        schemaErrors.forEach(e => console.log(`   - ${e}`));
    }
    console.log('─'.repeat(68));
    console.log(`Score: ${score}/12 (${tier})`);
    console.log(`Badge: ${badgeMd}\n`);
}

if (schemaErrors.length > 0 || toolRetryViolations.length > 0 || decisionProofViolations.length > 0 || (minScore > 0 && score < minScore)) {
    if (!asJson && !asSarif && minScore > 0 && score < minScore) {
        console.error(`❌ Score ${score}/12 is below --min-score ${minScore}.`);
    }
    process.exit(1);
}

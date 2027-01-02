// aiagent.org — ARS v1.2 (RFC-002) Zero-Dependency Go Reference Verifier (cli/ars_proof.go)
//
// Pure Go standard-library implementation (Go 1.21+, zero external dependencies):
// - RFC-002 deterministic canonical JSON (lexicographically sorted keys, unescaped UTF-8, omitted optional fields)
// - Native crypto/ed25519 verification with JWKS (OKP/Ed25519) strict kid matching
// - 2-pass linear & parallel fan-out/fan-in parent-hash DAG verification + 3-color DFS cycle detection
// - HITL approvalHash validation, expiry enforcement, and rejected-execution blocking
//
// Usage:
//   go run cli/ars_proof.go --verify-proofs schemas/examples/ars-v1.2-dag-trace.jsonl \
//       --jwks schemas/examples/ars-v1.2-test-jwks.json --json
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

var sha256Re = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type runSummary struct {
	RunID     string `json:"runId"`
	Topology  string `json:"topology"`
	Steps     int    `json:"steps"`
	Roots     int    `json:"roots"`
	MaxFanOut int    `json:"maxFanOut"`
	MaxFanIn  int    `json:"maxFanIn"`
}

type verifyResult struct {
	File               string       `json:"file"`
	Standard           string       `json:"standard"`
	RecordsVerified    int          `json:"recordsVerified"`
	RunsVerified       int          `json:"runsVerified"`
	Runs               []runSummary `json:"runs"`
	SignaturesVerified int          `json:"signaturesVerified"`
	CryptoVerified     bool         `json:"cryptoVerified"`
	Valid              bool         `json:"valid"`
	Errors             []string     `json:"errors"`
	Warnings           []string     `json:"warnings"`
}

type dagNode struct {
	rec   map[string]any
	label string
	hash  string
	ts    time.Time
	hasTs bool
}

type runGroup struct {
	nodes   []*dagNode
	byHash  map[string]*dagNode
	stepIDs map[string]bool
	isDag   bool
}

func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func sha256Digest(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func decodeAnyBase64(s string) ([]byte, error) {
	clean := strings.TrimSpace(s)
	clean = strings.ReplaceAll(clean, "-", "+")
	clean = strings.ReplaceAll(clean, "_", "/")
	if rem := len(clean) % 4; rem != 0 {
		clean += strings.Repeat("=", 4-rem)
	}
	return base64.StdEncoding.DecodeString(clean)
}

func loadJWKS(path string) (map[string]ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Kid string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]ed25519.PublicKey)
	for _, k := range doc.Keys {
		if k.Kty == "OKP" && k.Crv == "Ed25519" && k.X != "" && k.Kid != "" {
			pub, err := decodeAnyBase64(k.X)
			if err == nil && len(pub) == ed25519.PublicKeySize {
				out[k.Kid] = ed25519.PublicKey(pub)
			}
		}
	}
	return out, nil
}

func loadRecords(path string) ([]map[string]any, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	decNum := func(b []byte, dst any) error {
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.UseNumber()
		return dec.Decode(dst)
	}
	if strings.HasPrefix(trimmed, "[") {
		var arr []map[string]any
		if err := decNum([]byte(trimmed), &arr); err != nil {
			return nil, err
		}
		return arr, nil
	}
	var out []map[string]any
	for _, line := range strings.Split(trimmed, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		if err := decNum([]byte(line), &rec); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, nil
}

func strField(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func intField(m map[string]any, k string) (int, bool) {
	switch v := m[k].(type) {
	case json.Number:
		i, err := v.Int64()
		return int(i), err == nil
	case float64:
		return int(v), true
	default:
		return 0, false
	}
}

func parseISO(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, true
	}
	return time.Time{}, false
}

func verifyTrace(records []map[string]any, jwks map[string]ed25519.PublicKey, labelPath string) verifyResult {
	res := verifyResult{
		File:           labelPath,
		Standard:       "ARS-v1.2",
		CryptoVerified: jwks != nil,
		Runs:           []runSummary{},
		Errors:         []string{},
		Warnings:       []string{},
	}
	if len(records) == 0 {
		res.Errors = append(res.Errors, "Trace contains zero decision proof records.")
		return res
	}
	if jwks == nil {
		res.Warnings = append(res.Warnings, "Cryptographic signatures were NOT verified (pass --jwks to verify Ed25519 signatures).")
	}

	reqFields := []string{"schemaVersion", "runId", "stepId", "stepIndex", "timestamp", "actorPrincipal", "decisionType", "argsSha256", "signature"}
	groups := make(map[string]*runGroup)
	var runOrder []string
	sigsOK := 0

	for idx, rec := range records {
		stepID := strField(rec, "stepId")
		if stepID == "" {
			stepID = "unknown"
		}
		lbl := fmt.Sprintf("Step #%d (%s)", idx, stepID)
		for _, rf := range reqFields {
			if val, exists := rec[rf]; !exists || val == nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: missing required field %q.", lbl, rf))
			}
		}
		if idxNum, okIdx := intField(rec, "stepIndex"); !okIdx || idxNum < 0 {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: stepIndex must be a non-negative integer.", lbl))
		}
		ts, hasTs := parseISO(strField(rec, "timestamp"))
		if !hasTs {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: timestamp must be a valid ISO-8601 date-time string.", lbl))
		}
		argsSha := strField(rec, "argsSha256")
		if !sha256Re.MatchString(argsSha) {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: argsSha256 must match sha256:<64 hex>.", lbl))
		}
		if rawEvalSha, exists := rec["evaluationsSha256"]; exists && rawEvalSha != nil {
			if evalSha, ok := rawEvalSha.(string); !ok || !sha256Re.MatchString(evalSha) {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: evaluationsSha256 must match sha256:<64 hex>.", lbl))
			}
		}
		if rawEvalCnt, exists := rec["evaluationCount"]; exists && rawEvalCnt != nil {
			if cnt, ok := intField(rec, "evaluationCount"); !ok || cnt < 0 {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: evaluationCount must be a non-negative integer.", lbl))
			}
		}

		// Cryptographic Ed25519 verification with strict kid lookup
		if sigObj, ok := rec["signature"].(map[string]any); ok {
			alg := strField(sigObj, "alg")
			kid := strField(sigObj, "keyId")
			sigB64 := strField(sigObj, "sig")
			if (alg != "Ed25519" && alg != "ES256") || kid == "" || sigB64 == "" {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: signature requires alg, keyId, and sig.", lbl))
			} else if jwks != nil {
				pub, found := jwks[kid]
				if !found {
					res.Errors = append(res.Errors, fmt.Sprintf("%s: unknown signature.keyId %q not found in JWKS (strict kid matching).", lbl, kid))
				} else {
					unsigned := make(map[string]any, len(rec)-1)
					for k, v := range rec {
						if k != "signature" {
							unsigned[k] = v
						}
					}
					payload, err := canonicalJSON(unsigned)
					sigBytes, bErr := decodeAnyBase64(sigB64)
					if err != nil || bErr != nil || len(sigBytes) != ed25519.SignatureSize || !ed25519.Verify(pub, payload, sigBytes) {
						res.Errors = append(res.Errors, fmt.Sprintf("%s: Ed25519 signature verification FAILED for keyId %q.", lbl, kid))
					} else {
						sigsOK++
					}
				}
			}
		} else {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: signature must be an object.", lbl))
		}

		runID := strField(rec, "runId")
		if runID != "" {
			grp, exists := groups[runID]
			if !exists {
				grp = &runGroup{byHash: make(map[string]*dagNode), stepIDs: make(map[string]bool)}
				groups[runID] = grp
				runOrder = append(runOrder, runID)
			}
			if grp.stepIDs[stepID] {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: duplicate stepId %q inside runId %q.", lbl, stepID, runID))
			}
			grp.stepIDs[stepID] = true
			if _, hasArr := rec["parentStepHashes"].([]any); hasArr {
				grp.isDag = true
			}
			fullBytes, _ := canonicalJSON(rec)
			h := sha256Digest(fullBytes)
			n := &dagNode{rec: rec, label: lbl, hash: h, ts: ts, hasTs: hasTs}
			grp.nodes = append(grp.nodes, n)
			grp.byHash[h] = n
		}

		// HITL checks (required fields, approvalHash binding, rejected-execution block, expiry)
		if hitl, ok := rec["hitlApproval"].(map[string]any); ok {
			approver := strField(hitl, "approverPrincipal")
			decision := strField(hitl, "decision")
			approvedAt := strField(hitl, "approvedAt")
			_, hasApprovedAt := parseISO(approvedAt)
			approvalHash := strField(hitl, "approvalHash")
			outcome := strField(rec, "outcomeStatus")
			validDecision := decision == "approved" || decision == "rejected" || decision == "expired"
			if approver == "" || !validDecision || !hasApprovedAt || !sha256Re.MatchString(approvalHash) {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: hitlApproval requires approverPrincipal, decision (approved|rejected|expired), valid ISO approvedAt, and sha256 approvalHash.", lbl))
			} else {
				toolName := strField(rec, "toolName")
				expectedLegacy := sha256Digest([]byte(fmt.Sprintf("%s|%s|%s|%s", approver, runID, stepID, argsSha)))
				expectedV121 := ""
				if toolName != "" {
					expectedV121 = sha256Digest([]byte(fmt.Sprintf("%s|%s|%s|%s|%s", approver, runID, stepID, toolName, argsSha)))
				}
				if approvalHash != expectedLegacy && (expectedV121 == "" || approvalHash != expectedV121) {
					res.Errors = append(res.Errors, fmt.Sprintf("%s: hitlApproval.approvalHash does not match approverPrincipal|runId|stepId|[toolName|]argsSha256.", lbl))
				}
			}
			if outcome == "executed" && decision != "approved" {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: outcomeStatus=\"executed\" despite hitlApproval.decision=%q.", lbl, decision))
			}
			if rawExp, existsExp := hitl["expiresAt"]; existsExp && rawExp != nil && rawExp != "" {
				expStr := strField(hitl, "expiresAt")
				expTs, okExp := parseISO(expStr)
				if !okExp {
					res.Errors = append(res.Errors, fmt.Sprintf("%s: hitlApproval.expiresAt must be a valid ISO-8601 date-time string.", lbl))
				} else if outcome == "executed" && hasTs && ts.After(expTs) {
					res.Errors = append(res.Errors, fmt.Sprintf("%s: executed after hitlApproval.expiresAt (%s).", lbl, expStr))
				}
			}
		}
	}

	sort.Strings(runOrder)
	for _, runID := range runOrder {
		grp := groups[runID]
		if grp.isDag {
			edges := make(map[string][]string)
			childCounts := make(map[string]int)
			roots := 0
			maxFanIn := 0
			for _, n := range grp.nodes {
				var parents []string
				if rawArr, ok := n.rec["parentStepHashes"].([]any); ok {
					for _, p := range rawArr {
						if ps, okS := p.(string); okS {
							parents = append(parents, ps)
						}
					}
				} else if prev := strField(n.rec, "prevStepHash"); prev != "" {
					parents = []string{prev}
				}
				if len(parents) == 0 {
					roots++
					if n.rec["prevStepHash"] != nil {
						res.Errors = append(res.Errors, fmt.Sprintf("%s: DAG root must have prevStepHash=null or omitted.", n.label))
					}
					edges[n.hash] = nil
					continue
				}
				if len(parents) > maxFanIn {
					maxFanIn = len(parents)
				}
				var resolved []string
				for _, ph := range parents {
					if ph == n.hash {
						res.Errors = append(res.Errors, fmt.Sprintf("%s: DAG self-cycle detected.", n.label))
						continue
					}
					if _, found := grp.byHash[ph]; !found {
						res.Errors = append(res.Errors, fmt.Sprintf("%s: DAG parentStepHash %q not found in runId %q.", n.label, ph, runID))
						continue
					}
					resolved = append(resolved, ph)
					childCounts[ph]++
				}
				edges[n.hash] = resolved
			}
			if roots == 0 {
				res.Errors = append(res.Errors, fmt.Sprintf("Run %q: DAG has no root step (expected parentStepHashes=[]).", runID))
			}

			color := make(map[string]int)
			cycleReported := false
			var dfs func(string)
			dfs = func(h string) {
				color[h] = 1
				for _, ph := range edges[h] {
					if color[ph] == 1 {
						if !cycleReported {
							res.Errors = append(res.Errors, fmt.Sprintf("Run %q: cycle detected in parentStepHashes DAG.", runID))
							cycleReported = true
						}
						return
					}
					if color[ph] == 0 {
						dfs(ph)
					}
				}
				color[h] = 2
			}
			for _, n := range grp.nodes {
				if color[n.hash] == 0 {
					dfs(n.hash)
				}
			}

			maxFanOut := 0
			for _, c := range childCounts {
				if c > maxFanOut {
					maxFanOut = c
				}
			}
			res.Runs = append(res.Runs, runSummary{RunID: runID, Topology: "dag", Steps: len(grp.nodes), Roots: roots, MaxFanOut: maxFanOut, MaxFanIn: maxFanIn})
		} else {
			lastIdx := -1
			lastHash := ""
			for _, n := range grp.nodes {
				idxVal, _ := intField(n.rec, "stepIndex")
				if lastHash == "" {
					if idxVal == 0 && n.rec["prevStepHash"] != nil {
						res.Errors = append(res.Errors, fmt.Sprintf("%s: stepIndex 0 must have prevStepHash=null.", n.label))
					}
				} else {
					if idxVal != lastIdx+1 {
						res.Errors = append(res.Errors, fmt.Sprintf("%s: non-monotonic stepIndex %d after %d.", n.label, idxVal, lastIdx))
					}
					if strField(n.rec, "prevStepHash") != lastHash {
						res.Errors = append(res.Errors, fmt.Sprintf("%s: hash chain mismatch.", n.label))
					}
				}
				lastIdx = idxVal
				lastHash = n.hash
			}
			res.Runs = append(res.Runs, runSummary{RunID: runID, Topology: "linear", Steps: len(grp.nodes), Roots: 1, MaxFanOut: 1, MaxFanIn: 1})
		}
	}

	res.RecordsVerified = len(records)
	res.RunsVerified = len(groups)
	if jwks != nil {
		res.SignaturesVerified = sigsOK
	}
	res.Valid = len(res.Errors) == 0
	return res
}

func main() {
	tracePath := flag.String("verify-proofs", "", "Path to RFC-002 .jsonl or .json proof trace")
	jwksPath := flag.String("jwks", "", "Optional path to Ed25519 JWKS JSON file")
	asJSON := flag.Bool("json", false, "Emit structured JSON output")
	flag.Parse()

	if *tracePath == "" {
		fmt.Fprintln(os.Stderr, "Usage: go run cli/ars_proof.go --verify-proofs <trace.jsonl> [--jwks <keys.json>] [--json]")
		os.Exit(2)
	}
	records, err := loadRecords(*tracePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error loading trace: %v\n", err)
		os.Exit(1)
	}
	var jwks map[string]ed25519.PublicKey
	if *jwksPath != "" {
		jwks, err = loadJWKS(*jwksPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading JWKS: %v\n", err)
			os.Exit(1)
		}
	}
	res := verifyTrace(records, jwks, *tracePath)
	if *asJSON {
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
	} else if res.Valid {
		fmt.Printf("ARS v1.2 Go Verifier — %s: ✅ PASSED (records=%d, sigs=%d)\n", *tracePath, res.RecordsVerified, res.SignaturesVerified)
	} else {
		fmt.Printf("ARS v1.2 Go Verifier — %s: ❌ FAILED (%d error(s))\n", *tracePath, len(res.Errors))
		for _, e := range res.Errors {
			fmt.Printf("  ✖ %s\n", e)
		}
	}
	if !res.Valid {
		os.Exit(1)
	}
}

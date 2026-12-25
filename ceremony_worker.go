// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// Isolated Phase 3 ceremony worker (stdin JSON, stdout JSON).
// Port of ceremony_worker.ts / ceremony_worker.py (algovoi-bubble-production
// 0.1.0).
//
// The worker reconstructs the root only for the duration of one requested
// operation, never accepts a root-return action, and returns only scoped
// material. Software memory wiping is best effort; this is not HSM
// equivalence.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const CeremonyWorkerMarker = "--algovoi-ceremony-worker"

var (
	cwAllowedActions = map[string]bool{
		"derive_era_key": true,
		"seal":           true,
		"open":           true,
	}
	cwHexLowerRe = regexp.MustCompile(`^[0-9a-f]*$`)
	cwHex64Re    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	cwBase64Re   = regexp.MustCompile(`^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)
)

func cwHexBytes(value any, name string) ([]byte, error) {
	text, ok := value.(string)
	if !ok || len(text)%2 != 0 || !cwHexLowerRe.MatchString(text) {
		return nil, &CeremonyWorkerError{Message: name + " must be lowercase hex"}
	}
	return core.HexToBytes(text)
}

func cwDecodeBase64Strict(encoded string) ([]byte, error) {
	if len(encoded)%4 != 0 || !cwBase64Re.MatchString(encoded) {
		return nil, &CeremonyWorkerError{Message: "invalid base64"}
	}
	decoded, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, &CeremonyWorkerError{Message: "invalid base64"}
	}
	return decoded, nil
}

func cwErrorOutput(err error) map[string]any {
	message := ""
	if err != nil {
		message = err.Error()
	}
	if message == "" {
		message = "ceremony worker failed"
	}
	return map[string]any{"error": message, "ok": false, "result": map[string]any{}}
}

func cwIsPlainMap(value any) (map[string]any, bool) {
	m, ok := value.(map[string]any)
	if !ok || m == nil {
		return nil, false
	}
	return m, true
}

// RunWorkerRequest executes one worker request payload and returns the smap
// shaped as {error, ok, result}.
func RunWorkerRequest(payload any) map[string]any {
	result, err := cwRunWorkerRequest(payload)
	if err != nil {
		return cwErrorOutput(err)
	}
	return map[string]any{"error": "", "ok": true, "result": result}
}

func cwRunWorkerRequest(payload any) (result map[string]any, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			err = &CeremonyWorkerError{Message: "ceremony worker failed"}
		}
	}()
	body, ok := cwIsPlainMap(payload)
	if !ok || len(body) != 2 {
		return nil, &CeremonyWorkerError{Message: "worker payload must contain request and operation"}
	}
	requestRaw, hasRequest := body["request"]
	operationRaw, hasOperation := body["operation"]
	if !hasRequest || !hasOperation {
		return nil, &CeremonyWorkerError{Message: "worker payload must contain request and operation"}
	}
	request, okRequest := cwIsPlainMap(requestRaw)
	operation, okOperation := cwIsPlainMap(operationRaw)
	if !okRequest || !okOperation {
		return nil, &CeremonyWorkerError{Message: "worker request and operation must be objects"}
	}
	action, okAction := request["action"].(string)
	if !okAction || !cwAllowedActions[action] {
		return nil, &CeremonyWorkerError{Message: "unsupported ceremony action"}
	}
	if schema, _ := request["schema"].(string); schema != CeremonySchema {
		return nil, &CeremonyWorkerError{Message: "ceremony request schema mismatch"}
	}
	rootCommitment, okRoot := request["root_commitment"].(string)
	if !okRoot || !cwHex64Re.MatchString(rootCommitment) {
		return nil, &CeremonyWorkerError{Message: "root_commitment must be 64 lowercase hex"}
	}
	targetEra, okEra := bpIntFromAny(request["target_era"])
	if !okEra || targetEra < 1 || targetEra > core.LifeMaxEpoch {
		return nil, &CeremonyWorkerError{Message: "target_era is out of range"}
	}
	suiteID, okSuite := request["suite_id"].(string)
	purpose, okPurpose := request["purpose"].(string)
	if !okSuite || suiteID == "" || !okPurpose || purpose == "" {
		return nil, &CeremonyWorkerError{Message: "suite_id and purpose are required"}
	}
	metadata, okMetadata := cwIsPlainMap(operation["metadata"])
	if !okMetadata {
		return nil, &CeremonyWorkerError{Message: "operation metadata must be an object"}
	}
	if rootValue, _ := metadata["root_commitment"].(string); rootValue != rootCommitment {
		return nil, &CeremonyWorkerError{Message: "root commitment mismatch"}
	}
	rawShards, okShards := bpAsList(operation["shards"])
	if !okShards || len(rawShards) == 0 {
		return nil, &CeremonyWorkerError{Message: "operation shards are required"}
	}
	shards := make([][]byte, 0, len(rawShards))
	for _, encodedRaw := range rawShards {
		encoded, okString := encodedRaw.(string)
		if !okString {
			return nil, &CeremonyWorkerError{Message: "shard encoding must be a string"}
		}
		shard, decodeErr := cwDecodeBase64Strict(encoded)
		if decodeErr != nil {
			return nil, &CeremonyWorkerError{Message: "shard encoding is invalid"}
		}
		shards = append(shards, shard)
	}
	habitat, err := cwHexBytes(operation["habitat"], "habitat")
	if err != nil {
		return nil, err
	}
	habitatDigest, err := cwHexBytes(operation["habitat_digest"], "habitat_digest")
	if err != nil {
		return nil, err
	}
	mlkemCTDigest, err := cwHexBytes(operation["mlkem_ct_digest"], "mlkem_ct_digest")
	if err != nil {
		return nil, err
	}
	if len(habitatDigest) != 32 || len(mlkemCTDigest) != 32 {
		return nil, &CeremonyWorkerError{Message: "ERA KDF digests must be 32 bytes"}
	}
	custody := core.NewRootCustody(shards, metadata)
	if _, err := custody.Enter(); err != nil {
		return nil, err
	}
	defer custody.Exit()
	switch action {
	case "derive_era_key":
		key, err := custody.DeriveEraKey(suiteID, targetEra, habitatDigest, mlkemCTDigest, purpose)
		if err != nil {
			return nil, err
		}
		return map[string]any{"era_key": core.BytesToHex(key)}, nil
	case "seal":
		plaintext, err := cwHexBytes(operation["plaintext"], "plaintext")
		if err != nil {
			return nil, err
		}
		storePath, okPath := operation["vault_store"].(string)
		if !okPath || storePath == "" || strings.ContainsRune(storePath, 0) {
			return nil, &CeremonyWorkerError{Message: "vault_store is required for seal"}
		}
		blob, err := SealWithShares(plaintext, storePath, shards, metadata, targetEra, habitat)
		if err != nil {
			return nil, err
		}
		return map[string]any{"blob": core.BytesToHex(blob)}, nil
	case "open":
		blob, err := cwHexBytes(operation["blob"], "blob")
		if err != nil {
			return nil, err
		}
		storePath, okPath := operation["vault_store"].(string)
		if !okPath || storePath == "" || strings.ContainsRune(storePath, 0) {
			return nil, &CeremonyWorkerError{Message: "vault_store is required for open"}
		}
		plaintext, openErr := custody.Open(blob, targetEra, habitat)
		if openErr != nil {
			if _, isLife := openErr.(*core.LifeError); !isLife {
				return nil, openErr
			}
			plaintext, err = OpenWithShares(blob, storePath, shards, metadata, targetEra, habitat)
			if err != nil {
				return nil, err
			}
		}
		return map[string]any{"plaintext": core.BytesToHex(plaintext)}, nil
	}
	return nil, &CeremonyWorkerError{Message: "unsupported ceremony action"}
}

// WorkerOutputJSON renders a worker output mapping compactly.
func WorkerOutputJSON(output any) string {
	out := map[string]any{}
	if m, ok := bpAsMap(output); ok {
		for _, key := range []string{"error", "ok", "result"} {
			if value, exists := m[key]; exists {
				out[key] = value
			}
		}
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(out); err != nil {
		return `{"error":"ceremony worker failed","ok":false,"result":{}}`
	}
	return strings.TrimSuffix(buffer.String(), "\n")
}

// CeremonyWorkerMain runs the stdin/stdout worker protocol and returns 0 on
// success, 1 otherwise.
func CeremonyWorkerMain() int {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		message := "invalid worker input: " + err.Error()
		_, _ = os.Stdout.WriteString(WorkerOutputJSON(map[string]any{
			"error": message, "ok": false, "result": map[string]any{},
		}) + "\n")
		return 1
	}
	payload, parseErr := brokerParseJSONAny(raw)
	if parseErr != nil {
		message := "invalid worker input: " + parseErr.Error()
		_, _ = os.Stdout.WriteString(WorkerOutputJSON(map[string]any{
			"error": message, "ok": false, "result": map[string]any{},
		}) + "\n")
		return 1
	}
	output := RunWorkerRequest(payload)
	_, _ = os.Stdout.WriteString(WorkerOutputJSON(output) + "\n")
	if okValue, okBool := output["ok"].(bool); okBool && okValue {
		return 0
	}
	return 1
}

// RunCeremonyWorkerCLI dispatches the worker when the process was started with
// the worker marker; it returns (handled, exitCode).
func RunCeremonyWorkerCLI(args []string) (bool, int) {
	if len(args) < 1 || args[0] != CeremonyWorkerMarker {
		return false, 0
	}
	return true, CeremonyWorkerMain()
}

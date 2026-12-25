// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	WitnessSchema = "bubble-production-witness-v1"
	GenesisDigest = "0000000000000000000000000000000000000000000000000000000000000000"
)

var (
	witTokenRe          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$`)
	witHex64Re          = regexp.MustCompile(`^[0-9a-f]{64}$`)
	witProcToken        = rotUUID()
	witnessNow          = time.Now
	witnessProcessAlive = witnessProcessAlivePlatform
)

// WitnessError reports a witness refusal.
type WitnessError struct{ Message string }

func (e *WitnessError) Error() string { return e.Message }

// WitnessRollbackError reports a witness rollback or gap refusal.
type WitnessRollbackError struct{ Message string }

func (e *WitnessRollbackError) Error() string { return e.Message }

func (e *WitnessRollbackError) Unwrap() error { return &WitnessError{Message: e.Message} }

// WitnessConflictError reports a conflicting head at the same sequence.
type WitnessConflictError struct{ Message string }

func (e *WitnessConflictError) Error() string { return e.Message }

func (e *WitnessConflictError) Unwrap() error { return &WitnessError{Message: e.Message} }

func witRequireHex64(value any, name string) (string, error) {
	s, ok := value.(string)
	if !ok || !witHex64Re.MatchString(s) {
		return "", &WitnessError{Message: name + " must be 64 lowercase hex characters"}
	}
	return s, nil
}

func witHostKey(value string) string {
	return strings.ToLower(strings.TrimRight(value, "."))
}

func witCloneMap(value map[string]any) map[string]any {
	if value == nil {
		return nil
	}
	data, err := json.Marshal(value)
	if err != nil {
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[key] = item
		}
		return out
	}
	parsed, err := core.Loads(string(data))
	if err != nil {
		out := make(map[string]any, len(value))
		for key, item := range value {
			out[key] = item
		}
		return out
	}
	return parsed
}

func witTryPublishExclusive(targetPath, payload string) (bool, error) {
	tempPath := targetPath + "." + itoa(os.Getpid()) + "." + rotUUID() + ".tmp"
	f, err := os.OpenFile(tempPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	writeErr := func() error {
		if err := WriteAllSync(int(f.Fd()), []byte(payload)); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil {
		_ = os.Remove(tempPath)
		return false, writeErr
	}
	if closeErr != nil {
		_ = os.Remove(tempPath)
		return false, closeErr
	}
	defer func() { _ = os.Remove(tempPath) }()
	if err := os.Link(tempPath, targetPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func witLockOwnerState(text string) string {
	var parsed any
	if err := json.Unmarshal([]byte(text), &parsed); err != nil {
		return "dead"
	}
	record, ok := parsed.(map[string]any)
	if !ok || record == nil {
		return "dead"
	}
	rawPID, hasPID := record["pid"]
	if !hasPID {
		return "dead"
	}
	pidNum, ok := bpFiniteNumber(rawPID)
	if !ok {
		return "dead"
	}
	pid := int(pidNum)
	if pid == os.Getpid() {
		if proc, _ := record["proc"].(string); proc == witProcToken {
			return "alive"
		}
		return "dead"
	}
	if witnessProcessAlive(pid) {
		return "alive"
	}
	return "dead"
}

func witLockPayload() string {
	data, _ := json.Marshal(map[string]any{
		"pid":   os.Getpid(),
		"ts":    witnessNow().UnixMilli(),
		"token": rotUUID(),
		"proc":  witProcToken,
	})
	return string(data)
}

func witWithFileLock(filePath string, fn func() error) error {
	lockPath := filePath + ".lock.go"
	reclaimPath := lockPath + ".reclaim"
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o755); err != nil {
		return &WitnessError{Message: "witness state lock could not be acquired"}
	}
	started := witnessNow()
	payload := witLockPayload()
	for {
		published, err := witTryPublishExclusive(lockPath, payload)
		if err == nil && published {
			break
		}
		var text *string
		if raw, readErr := os.ReadFile(lockPath); readErr == nil {
			value := string(raw)
			text = &value
		}
		// If publish failed and the lock does not exist, fall through to the
		// deadline check and sleep; spinning here would bypass the 10s timeout.
		stale := text != nil && witLockOwnerState(*text) == "dead"
		if stale {
			reclaimPayload := witLockPayload()
			claimed, claimErr := witTryPublishExclusive(reclaimPath, reclaimPayload)
			if claimErr == nil && claimed {
				func() {
					defer func() {
						if raw, readErr := os.ReadFile(reclaimPath); readErr == nil && string(raw) == reclaimPayload {
							_ = os.Remove(reclaimPath)
						}
					}()
					current, readErr := os.ReadFile(lockPath)
					if readErr != nil {
						if !errors.Is(readErr, os.ErrNotExist) {
							return
						}
						return
					}
					if string(current) == *text {
						if err := os.Remove(lockPath); err != nil && !errors.Is(err, os.ErrNotExist) {
							return
						}
					}
				}()
				continue
			}
			var reclaimText *string
			if raw, readErr := os.ReadFile(reclaimPath); readErr == nil {
				value := string(raw)
				reclaimText = &value
			} else if errors.Is(readErr, os.ErrNotExist) {
				continue
			}
			if reclaimText != nil && witLockOwnerState(*reclaimText) == "dead" {
				_ = os.Remove(reclaimPath)
				continue
			}
		}
		if witnessNow().Sub(started) > 10*time.Second {
			return &WitnessError{Message: "witness state lock could not be acquired"}
		}
		time.Sleep(10 * time.Millisecond)
	}
	defer func() {
		if raw, err := os.ReadFile(lockPath); err == nil && string(raw) == payload {
			_ = os.Remove(lockPath)
		}
	}()
	return fn()
}

type witnessStreamEntry struct {
	Sequence int
	Digest   string
	Receipt  map[string]any
}

type witnessState struct {
	Schema  string
	Streams map[string]witnessStreamEntry
}

// WitnessOptions configures NewWitness.
type WitnessOptions struct {
	Host       string
	BrokerHost string
	KeyID      string
	Metrics    *ProductionMetrics
}

// Witness is a durable monotonic head anchor.
type Witness struct {
	keypair    *HybridKeyPair
	public     *HybridPublicKey
	path       string
	host       string
	brokerHost string
	keyID      string
	metrics    *ProductionMetrics
	state      *witnessState
}

// NewWitness validates options and loads witness state.
func NewWitness(keypair *HybridKeyPair, filePath string, options WitnessOptions) (*Witness, error) {
	if keypair == nil || keypair.public == nil {
		return nil, &WitnessError{Message: "witness keypair must be a HybridKeyPair"}
	}
	if !witTokenRe.MatchString(options.Host) {
		return nil, &WitnessError{Message: "witness host must be a bounded token"}
	}
	if !witTokenRe.MatchString(options.BrokerHost) {
		return nil, &WitnessError{Message: "broker host must be a bounded token"}
	}
	if witHostKey(options.Host) == witHostKey(options.BrokerHost) {
		return nil, &WitnessError{Message: "witness must be on a separate host from the broker"}
	}
	keyID := options.KeyID
	if keyID == "" {
		keyID = "witness-1"
	}
	if !witTokenRe.MatchString(keyID) {
		return nil, &WitnessError{Message: "witness key_id must be a bounded token"}
	}
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		absPath = filePath
	}
	witness := &Witness{
		keypair:    keypair,
		public:     keypair.public,
		path:       absPath,
		host:       options.Host,
		brokerHost: options.BrokerHost,
		keyID:      keyID,
		metrics:    options.Metrics,
	}
	state, err := witness.load()
	if err != nil {
		return nil, err
	}
	witness.state = state
	return witness, nil
}

// Public returns the witness verification public key.
func (w *Witness) Public() *HybridPublicKey { return w.public }

// AnchorID returns the witness anchor id.
func (w *Witness) AnchorID() string { return w.keyID }

func (w *Witness) String() string { return "Witness(<private key hidden>)" }

func (w *Witness) countConflict(label string) {
	if w.metrics == nil {
		return
	}
	_ = w.metrics.Inc("witness_conflicts_total", 1, MetricOptions{Reason: label})
}

func (w *Witness) load() (*witnessState, error) {
	raw, err := os.ReadFile(w.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &witnessState{Schema: WitnessSchema, Streams: map[string]witnessStreamEntry{}}, nil
		}
		return nil, &WitnessError{Message: "witness state is unreadable"}
	}
	var probe any
	if err := json.Unmarshal(raw, &probe); err != nil {
		return nil, &WitnessError{Message: "witness state is unreadable"}
	}
	if _, ok := probe.(map[string]any); !ok {
		return nil, &WitnessError{Message: "witness state is malformed"}
	}
	record, err := core.Loads(string(raw))
	if err != nil || record == nil {
		return nil, &WitnessError{Message: "witness state is malformed"}
	}
	keys := make([]string, 0, len(record))
	for key := range record {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) != 2 || keys[0] != "schema" || keys[1] != "streams" {
		return nil, &WitnessError{Message: "witness state is malformed"}
	}
	schema, _ := record["schema"].(string)
	streamsRaw, ok := record["streams"].(map[string]any)
	if schema != WitnessSchema || !ok || streamsRaw == nil {
		return nil, &WitnessError{Message: "witness state is malformed"}
	}
	streams := make(map[string]witnessStreamEntry, len(streamsRaw))
	for streamID, rawEntry := range streamsRaw {
		if !witTokenRe.MatchString(streamID) {
			return nil, &WitnessError{Message: "witness state entry is malformed"}
		}
		entry, ok := rawEntry.(map[string]any)
		if !ok || entry == nil {
			return nil, &WitnessError{Message: "witness state entry is malformed"}
		}
		sequence, okSeq := bpIntFromAny(entry["sequence"])
		digest, _ := entry["digest"].(string)
		receipt, okReceipt := entry["receipt"].(map[string]any)
		if !okSeq || sequence < 1 || !witHex64Re.MatchString(digest) || !okReceipt || receipt == nil {
			return nil, &WitnessError{Message: "witness state entry is malformed"}
		}
		streams[streamID] = witnessStreamEntry{Sequence: sequence, Digest: digest, Receipt: receipt}
	}
	return &witnessState{Schema: schema, Streams: streams}, nil
}

func (w *Witness) stateToMap(state *witnessState) map[string]any {
	streams := make(map[string]any, len(state.Streams))
	for streamID, entry := range state.Streams {
		streams[streamID] = map[string]any{
			"sequence": entry.Sequence,
			"digest":   entry.Digest,
			"receipt":  entry.Receipt,
		}
	}
	return map[string]any{"schema": state.Schema, "streams": streams}
}

func (w *Witness) save(state *witnessState) error {
	dir := filepath.Dir(w.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return &WitnessError{Message: "witness state could not be saved"}
	}
	temp := w.path + "." + rotUUID() + ".tmp"
	data, err := json.Marshal(w.stateToMap(state))
	if err != nil {
		return &WitnessError{Message: "witness state could not be saved"}
	}
	f, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return &WitnessError{Message: "witness state could not be saved"}
	}
	writeErr := func() error {
		if err := WriteAllSync(int(f.Fd()), data); err != nil {
			return err
		}
		return f.Sync()
	}()
	closeErr := f.Close()
	if writeErr != nil || closeErr != nil {
		_ = os.Remove(temp)
		return &WitnessError{Message: "witness state could not be saved"}
	}
	if err := os.Rename(temp, w.path); err != nil {
		_ = os.Remove(temp)
		return &WitnessError{Message: "witness state could not be saved"}
	}
	_ = FsyncDirectory(dir)
	_ = os.Chmod(w.path, 0o600)
	return nil
}

// Head returns the stored head for a stream, or nil when absent.
func (w *Witness) Head(streamID string) (map[string]any, error) {
	if !witTokenRe.MatchString(streamID) {
		return nil, &WitnessError{Message: "stream_id must be a bounded token"}
	}
	var result map[string]any
	err := witWithFileLock(w.path, func() error {
		state, err := w.load()
		if err != nil {
			return err
		}
		w.state = state
		entry, ok := state.Streams[streamID]
		if !ok {
			result = nil
			return nil
		}
		result = map[string]any{
			"sequence": entry.Sequence,
			"digest":   entry.Digest,
			"receipt":  witCloneMap(entry.Receipt),
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// Anchor records a monotonic head and returns the signed receipt.
func (w *Witness) Anchor(streamID string, sequence int, digest string) (map[string]any, error) {
	if !witTokenRe.MatchString(streamID) {
		return nil, &WitnessError{Message: "stream_id must be a bounded token"}
	}
	if sequence < 1 {
		return nil, &WitnessError{Message: "sequence must be an integer >= 1"}
	}
	if _, err := witRequireHex64(digest, "digest"); err != nil {
		return nil, err
	}
	var result map[string]any
	err := witWithFileLock(w.path, func() error {
		state, err := w.load()
		if err != nil {
			return err
		}
		w.state = state
		current, exists := state.Streams[streamID]
		previousDigest := GenesisDigest
		if !exists {
			if sequence != 1 {
				w.countConflict("head_conflict")
				return &WitnessRollbackError{Message: "witness requires genesis sequence 1"}
			}
		} else {
			if sequence < current.Sequence {
				w.countConflict("head_conflict")
				return &WitnessRollbackError{Message: "witness head rollback refused"}
			}
			if sequence == current.Sequence {
				if digest == current.Digest {
					result = witCloneMap(current.Receipt)
					return nil
				}
				w.countConflict("witness_conflict")
				return &WitnessConflictError{Message: "witness head conflict at sequence"}
			}
			if sequence != current.Sequence+1 {
				w.countConflict("head_conflict")
				return &WitnessRollbackError{Message: "witness sequence gap refused"}
			}
			previousDigest = current.Digest
		}
		payload := map[string]any{
			"schema":          WitnessSchema,
			"stream_id":       streamID,
			"sequence":        sequence,
			"digest":          digest,
			"previous_digest": previousDigest,
			"anchor_id":       w.keyID,
		}
		statement, err := SignPayload(w.keypair, payload, SignOptions{Era: 0, SuiteID: ProductionSuite})
		if err != nil {
			return err
		}
		receipt := auditCloneMap(payload)
		receipt["statement"] = statement
		nextStreams := make(map[string]witnessStreamEntry, len(state.Streams)+1)
		for id, entry := range state.Streams {
			nextStreams[id] = entry
		}
		nextStreams[streamID] = witnessStreamEntry{Sequence: sequence, Digest: digest, Receipt: receipt}
		nextState := &witnessState{Schema: WitnessSchema, Streams: nextStreams}
		if err := w.save(nextState); err != nil {
			return err
		}
		w.state = nextState
		result = witCloneMap(receipt)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

// VerifyReceipt verifies a witness receipt against a public key.
func VerifyReceipt(receipt any, publicKey *HybridPublicKey) (result bool) {
	defer func() {
		if recover() != nil {
			result = false
		}
	}()
	r, ok := bpAsMap(receipt)
	if !ok || r == nil {
		return false
	}
	keys := make([]string, 0, len(r))
	for key := range r {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	expectedKeys := []string{"anchor_id", "digest", "previous_digest", "schema", "sequence", "statement", "stream_id"}
	if !auditEqualStrings(keys, expectedKeys) {
		return false
	}
	if schema, _ := r["schema"].(string); schema != WitnessSchema {
		return false
	}
	streamID, _ := r["stream_id"].(string)
	if !witTokenRe.MatchString(streamID) {
		return false
	}
	sequence, okSeq := bpIntFromAny(r["sequence"])
	if !okSeq || sequence < 1 {
		return false
	}
	digest, _ := r["digest"].(string)
	if !witHex64Re.MatchString(digest) {
		return false
	}
	previousDigest, _ := r["previous_digest"].(string)
	if !witHex64Re.MatchString(previousDigest) {
		return false
	}
	anchorID, _ := r["anchor_id"].(string)
	if !witTokenRe.MatchString(anchorID) {
		return false
	}
	if !VerifySignedStatement(r["statement"], publicKey, VerifyOptions{ExpectedSuite: ProductionSuite, ExpectedEra: 0}) {
		return false
	}
	statement, ok := bpAsMap(r["statement"])
	if !ok || statement == nil {
		return false
	}
	payload, ok := bpAsMap(statement["payload"])
	if !ok || payload == nil {
		return false
	}
	payloadKeys := make([]string, 0, len(payload))
	for key := range payload {
		payloadKeys = append(payloadKeys, key)
	}
	sort.Strings(payloadKeys)
	expectedPayloadKeys := []string{"anchor_id", "digest", "previous_digest", "schema", "sequence", "stream_id"}
	if !auditEqualStrings(payloadKeys, expectedPayloadKeys) {
		return false
	}
	if schema, _ := payload["schema"].(string); schema != WitnessSchema {
		return false
	}
	if value, _ := payload["stream_id"].(string); value != streamID {
		return false
	}
	if value, ok := bpIntFromAny(payload["sequence"]); !ok || value != sequence {
		return false
	}
	if value, _ := payload["digest"].(string); value != digest {
		return false
	}
	if value, _ := payload["previous_digest"].(string); value != previousDigest {
		return false
	}
	if value, _ := payload["anchor_id"].(string); value != anchorID {
		return false
	}
	return true
}

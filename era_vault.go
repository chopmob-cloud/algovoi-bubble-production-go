// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

import (
	"crypto/sha256"
	"errors"

	"github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

const (
	VaultSuite   = "bubble-production-era-vault-v1"
	VaultPurpose = "era-vault"
	VaultWindow  = 64
)

// EraVaultError reports an era vault refusal.
type EraVaultError struct{ Message string }

func (e *EraVaultError) Error() string { return e.Message }

func evVaultKey(shards [][]byte, metadata any, habitat []byte) (key []byte, err error) {
	defer func() {
		if recover() != nil {
			key = nil
			err = &EraVaultError{Message: "era vault key derivation failed"}
		}
	}()
	sum := sha256.Sum256(core.ConcatBytes(core.UTF8("bubble-production-era-vault|"), habitat))
	digest := sum[:]
	err = core.WithCustody(shards, metadata, func(custody *core.RootCustody) error {
		derived, derr := custody.DeriveEraKey(VaultSuite, 1, digest, digest, VaultPurpose)
		if derr != nil {
			return derr
		}
		key = derived
		return nil
	})
	if err != nil {
		return nil, &EraVaultError{Message: "era vault key derivation failed"}
	}
	return key, nil
}

// VaultKeyFromShares derives the per-root, per-habitat vault key.
func VaultKeyFromShares(shards [][]byte, metadata any, habitat []byte) ([]byte, error) {
	return evVaultKey(shards, metadata, habitat)
}

func evOpenStore(storePath string) (*core.EpochStore, error) {
	store, err := core.NewEpochStore(storePath, VaultWindow)
	if err != nil {
		return nil, &EraVaultError{Message: "era vault store refused: " + err.Error()}
	}
	return store, nil
}

func evEraKey(store *core.EpochStore, era int, key []byte) ([]byte, error) {
	value, err := store.Get(int64(era), key, nil)
	if err == nil {
		return value, nil
	}
	var storeErr *core.StoreError
	if !errors.As(err, &storeErr) || storeErr.Message != "unknown era" {
		return nil, err
	}
	created, createErr := store.Create(int64(era), key)
	if createErr == nil {
		return created, nil
	}
	var createStoreErr *core.StoreError
	if !errors.As(createErr, &createStoreErr) {
		return nil, createErr
	}
	return store.Get(int64(era), key, nil)
}

func evWrap(err error, prefix string) error {
	var storeErr *core.StoreError
	if errors.As(err, &storeErr) {
		return &EraVaultError{Message: prefix + ": " + storeErr.Message}
	}
	var lifeErr *core.LifeError
	if errors.As(err, &lifeErr) {
		return &EraVaultError{Message: prefix + ": " + lifeErr.Message}
	}
	return err
}

// SealWithShares seals plaintext under a threshold-derived vault era key.
func SealWithShares(plaintext any, storePath string, shards [][]byte, metadata any, era int, habitat []byte) ([]byte, error) {
	data, ok := plaintext.([]byte)
	if !ok {
		return nil, &EraVaultError{Message: "plaintext must be bytes"}
	}
	key, err := evVaultKey(shards, metadata, habitat)
	if err != nil {
		return nil, err
	}
	store, err := evOpenStore(storePath)
	if err != nil {
		return nil, err
	}
	eraKeyValue, err := evEraKey(store, era, key)
	if err != nil {
		return nil, evWrap(err, "era vault seal failed")
	}
	blob, err := core.Seal(eraKeyValue, data, era, habitat)
	if err != nil {
		return nil, evWrap(err, "era vault seal failed")
	}
	return blob, nil
}

// OpenWithShares opens a blob using a threshold-derived vault era key.
func OpenWithShares(blob any, storePath string, shards [][]byte, metadata any, era int, habitat []byte) ([]byte, error) {
	key, err := evVaultKey(shards, metadata, habitat)
	if err != nil {
		return nil, err
	}
	store, err := evOpenStore(storePath)
	if err != nil {
		return nil, err
	}
	blobBytes, ok := blob.([]byte)
	if !ok {
		return nil, &EraVaultError{Message: "era vault open failed: blob must be bytes"}
	}
	eraKeyValue, err := store.Get(int64(era), key, nil)
	if err != nil {
		return nil, evWrap(err, "era vault open failed")
	}
	plaintext, err := core.Open(eraKeyValue, blobBytes, era, habitat)
	if err != nil {
		return nil, evWrap(err, "era vault open failed")
	}
	return plaintext, nil
}

// DestroyEra destroys one era key from the store.
func DestroyEra(storePath string, shards [][]byte, metadata any, era int, habitat []byte) (bool, error) {
	key, err := evVaultKey(shards, metadata, habitat)
	if err != nil {
		return false, err
	}
	store, err := evOpenStore(storePath)
	if err != nil {
		return false, err
	}
	destroyed, err := store.Destroy(int64(era), key)
	if err != nil {
		var storeErr *core.StoreError
		if errors.As(err, &storeErr) {
			return false, &EraVaultError{Message: "era vault destroy failed: " + storeErr.Message}
		}
		return false, err
	}
	return destroyed, nil
}

// ---------------------------------------------------------------------------
// Custodian-bound terminal path (Bubble v1.0.1 era_destroy)
// ---------------------------------------------------------------------------

func evIsTerminalCoreError(err error) bool {
	var eraDestroyErr *core.EraDestroyError
	if errors.As(err, &eraDestroyErr) {
		return true
	}
	var custodianErr *core.CustodianError
	return errors.As(err, &custodianErr)
}

func evWrapTerminalError(err error, prefix string) error {
	if err == nil {
		return nil
	}
	if evIsTerminalCoreError(err) {
		return &EraVaultError{Message: prefix + ": " + err.Error()}
	}
	return err
}

// TerminalEraVault is the custodian-bound era vault with terminal destroy
// support. The vault directory holds only index.json (store id, era sets and
// tombstones); the custodian is the sole key boundary.
type TerminalEraVault struct {
	store  *core.DestroyableEraStore
	Window int
}

// NewTerminalEraVault opens or creates a custodian-bound vault. The window
// defaults to VaultWindow (64).
func NewTerminalEraVault(storePath string, custodian any, window ...int) (*TerminalEraVault, error) {
	w := VaultWindow
	if len(window) > 0 {
		w = window[0]
	}
	store, err := core.NewDestroyableEraStore(storePath, custodian, w)
	if err != nil {
		return nil, &EraVaultError{Message: "era vault store refused: " + err.Error()}
	}
	return &TerminalEraVault{store: store, Window: w}, nil
}

// StoreId returns the random store id persisted in the vault index.
func (v *TerminalEraVault) StoreId() ([]byte, error) {
	value, err := v.store.StoreID()
	if err != nil {
		return nil, evWrapTerminalError(err, "era vault store refused")
	}
	return value, nil
}

// StoreID is the initialism-style alias for StoreId.
func (v *TerminalEraVault) StoreID() ([]byte, error) { return v.StoreId() }

// Create registers a fresh era key in the custodian and vault index.
func (v *TerminalEraVault) Create(era int) error {
	return evWrapTerminalError(v.store.Create(era), "era vault create failed")
}

// Seal encrypts plaintext under the custodian-held era key, auto-creating the
// era when the vault index reports EraUnknownError.
func (v *TerminalEraVault) Seal(plaintext any, era int, habitat any, epoch ...int) ([]byte, error) {
	data, ok := plaintext.([]byte)
	if !ok {
		return nil, &EraVaultError{Message: "plaintext must be bytes"}
	}
	if data == nil {
		data = []byte{}
	}
	epochValue := era
	if len(epoch) > 0 {
		epochValue = epoch[0]
	}
	blob, err := v.store.Seal(era, data, epochValue, habitat)
	if err != nil {
		var unknownErr *core.EraUnknownError
		if errors.As(err, &unknownErr) {
			if createErr := v.store.Create(era); createErr != nil {
				if evIsTerminalCoreError(createErr) {
					return nil, &EraVaultError{Message: "era vault seal failed: " + createErr.Error()}
				}
				return nil, createErr
			}
			retryBlob, retryErr := v.store.Seal(era, data, epochValue, habitat)
			if retryErr != nil {
				if evIsTerminalCoreError(retryErr) {
					return nil, &EraVaultError{Message: "era vault seal failed: " + retryErr.Error()}
				}
				return nil, retryErr
			}
			return retryBlob, nil
		}
		return nil, evWrapTerminalError(err, "era vault seal failed")
	}
	return blob, nil
}

// Open decrypts a blob under the custodian-held era key.
func (v *TerminalEraVault) Open(blob any, era int, habitat any, epoch ...int) ([]byte, error) {
	data, ok := blob.([]byte)
	if !ok {
		return nil, &EraVaultError{Message: "blob must be bytes"}
	}
	epochValue := era
	if len(epoch) > 0 {
		epochValue = epoch[0]
	}
	plaintext, err := v.store.Open(era, data, epochValue, habitat)
	if err != nil {
		return nil, evWrapTerminalError(err, "era vault open failed")
	}
	return plaintext, nil
}

// Destroy terminally destroys an era in the custodian and tombstones it.
func (v *TerminalEraVault) Destroy(era int) (bool, error) {
	destroyed, err := v.store.Destroy(era)
	if err != nil {
		return false, evWrapTerminalError(err, "era vault destroy failed")
	}
	return destroyed, nil
}

// Status reports the custodian-authoritative status of an era.
func (v *TerminalEraVault) Status(era int) (string, error) {
	status, err := v.store.Status(era)
	if err != nil {
		return "", evWrapTerminalError(err, "era vault status failed")
	}
	return status, nil
}

// Eras returns the vault eras the custodian reports as alive.
func (v *TerminalEraVault) Eras() ([]int, error) {
	eras, err := v.store.Eras()
	if err != nil {
		return nil, evWrapTerminalError(err, "era vault eras failed")
	}
	return eras, nil
}

// Prune destroys eras older than current - window. PruneIncompleteError is
// mapped to an EraVaultError carrying its message.
func (v *TerminalEraVault) Prune(current int) ([]int, error) {
	eras, err := v.store.Prune(current)
	if err == nil {
		return eras, nil
	}
	var incomplete *core.PruneIncompleteError
	if errors.As(err, &incomplete) {
		return eras, &EraVaultError{Message: "era vault prune failed: " + incomplete.Error()}
	}
	return eras, evWrapTerminalError(err, "era vault prune failed")
}

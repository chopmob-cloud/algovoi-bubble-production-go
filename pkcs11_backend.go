// SPDX-License-Identifier: Apache-2.0
package bubbleproduction

// PKCS#11 token backend for the composite hybrid signer.
//
// Port of pkcs11_backend.ts / pkcs11_backend.py (algovoi-bubble-production
// 0.1.0). The backend keeps the user PIN and token session inside this object.
// It looks up private and public key objects by pinned label and CKA_ID, never
// exports private key material, and supports Ed25519 through CKM_EDDSA. An
// ML-DSA-65 mechanism is used only when the deployment explicitly supplies a
// supported mechanism value; SoftHSM 2.6.1 does not advertise one, so
// Capability returns false rather than pretending the token can sign the PQC
// half.
//
// Go has no cgo PKCS#11 binding in this package (and cgo is deliberately not
// required), so the binding API and library loader are injected through
// PKCS11BackendOptions. A nil LibLoader fails closed with
// "PKCS#11 native binding is not installed".

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
)

// PKCS11Object is one token object.
type PKCS11Object interface {
	GetAttribute(attribute string) any
	Sign(message []byte, mechanism any) any
}

// PKCS11Slot exposes the token mechanisms.
type PKCS11Slot interface {
	GetMechanisms() []any
}

// PKCS11Token is an opened token handle.
type PKCS11Token interface {
	Slot() PKCS11Slot
	Open(userPIN string, rw bool) PKCS11Session
}

// PKCS11Session is a logged-in session over a token.
type PKCS11Session interface {
	Token() PKCS11Token
	GetObjects(attributes map[string]any) []PKCS11Object
	Close()
}

// PKCS11Lib is a loaded PKCS#11 module.
type PKCS11Lib interface {
	GetTokens(tokenLabel string) []PKCS11Token
}

// PKCS11LibLoader loads a PKCS#11 module by path.
type PKCS11LibLoader func(modulePath string) PKCS11Lib

// PKCS11API names the binding attribute/object-class keys and mechanism
// constructor, mirroring the TypeScript injected api object.
type PKCS11API struct {
	AttributeClass   string
	AttributeLabel   string
	AttributeID      string
	AttributeECPoint string
	PublicKeyClass   string
	PrivateKeyClass  string
	Mechanism        func(value int) any
}

// PKCS11KeySpec pins the token objects of one signing half.
type PKCS11KeySpec struct {
	Label     string
	ObjectID  []byte
	Role      string
	Mechanism *int
}

// NewPKCS11KeySpec validates and constructs a pinned key spec.
func NewPKCS11KeySpec(label any, objectID any, role any, mechanism any) (*PKCS11KeySpec, error) {
	labelText, ok := label.(string)
	if !ok || labelText == "" {
		return nil, &SignerAdapterError{Message: "PKCS#11 key label must be non-empty"}
	}
	id, ok := objectID.([]byte)
	if !ok || len(id) == 0 {
		return nil, &SignerAdapterError{Message: "PKCS#11 key id must be non-empty bytes"}
	}
	roleText, ok := role.(string)
	if !ok || (roleText != "classical" && roleText != "pqc") {
		return nil, &SignerAdapterError{Message: "PKCS#11 role must be classical or pqc"}
	}
	var mech *int
	if mechanism != nil {
		value, ok := bpIntFromAny(mechanism)
		if !ok {
			return nil, &SignerAdapterError{Message: "PKCS#11 mechanism must be an int or None"}
		}
		mech = &value
	}
	objectCopy := append([]byte(nil), id...)
	return &PKCS11KeySpec{
		Label:     labelText,
		ObjectID:  objectCopy,
		Role:      roleText,
		Mechanism: mech,
	}, nil
}

// PKCS11KeySpecEntry is one keyRef/spec pair for slice-form KeySpecs.
type PKCS11KeySpecEntry struct {
	Ref  *KeyRef
	Spec *PKCS11KeySpec
}

// PKCS11BackendOptions configures NewPKCS11TokenBackend.
type PKCS11BackendOptions struct {
	ModulePath any
	TokenLabel any
	UserPIN    any
	KeySpecs   any
	LibLoader  PKCS11LibLoader
	API        *PKCS11API
}

type pkcs11SpecEntry struct {
	ref  *KeyRef
	spec *PKCS11KeySpec
}

// PKCS11TokenBackend is a SigningBackend over a PKCS#11 token library.
type PKCS11TokenBackend struct {
	modulePath string
	tokenLabel string
	pin        string
	specs      []pkcs11SpecEntry
	loadLib    PKCS11LibLoader
	api        *PKCS11API
}

func pkcs11ParseSpecs(value any) ([]pkcs11SpecEntry, bool) {
	if value == nil {
		return nil, false
	}
	switch specs := value.(type) {
	case map[*KeyRef]*PKCS11KeySpec:
		if len(specs) == 0 {
			return nil, false
		}
		entries := make([]pkcs11SpecEntry, 0, len(specs))
		for ref, spec := range specs {
			entries = append(entries, pkcs11SpecEntry{ref: ref, spec: spec})
		}
		return entries, true
	case []PKCS11KeySpecEntry:
		if len(specs) == 0 {
			return nil, false
		}
		entries := make([]pkcs11SpecEntry, 0, len(specs))
		for _, entry := range specs {
			entries = append(entries, pkcs11SpecEntry{ref: entry.Ref, spec: entry.Spec})
		}
		return entries, true
	case []any:
		if len(specs) == 0 {
			return nil, false
		}
		entries := make([]pkcs11SpecEntry, 0, len(specs))
		for _, item := range specs {
			switch typed := item.(type) {
			case PKCS11KeySpecEntry:
				entries = append(entries, pkcs11SpecEntry{ref: typed.Ref, spec: typed.Spec})
			case *PKCS11KeySpecEntry:
				if typed == nil {
					entries = append(entries, pkcs11SpecEntry{})
					continue
				}
				entries = append(entries, pkcs11SpecEntry{ref: typed.Ref, spec: typed.Spec})
			case []any:
				if len(typed) != 2 {
					entries = append(entries, pkcs11SpecEntry{})
					continue
				}
				ref, _ := typed[0].(*KeyRef)
				spec, _ := typed[1].(*PKCS11KeySpec)
				entries = append(entries, pkcs11SpecEntry{ref: ref, spec: spec})
			default:
				entries = append(entries, pkcs11SpecEntry{})
			}
		}
		return entries, true
	}
	return nil, false
}

// NewPKCS11TokenBackend validates options and binds the token backend.
func NewPKCS11TokenBackend(options PKCS11BackendOptions) (*PKCS11TokenBackend, error) {
	modulePath, ok := options.ModulePath.(string)
	if !ok || modulePath == "" {
		return nil, &SignerAdapterError{Message: "PKCS#11 module path must be non-empty"}
	}
	tokenLabel, ok := options.TokenLabel.(string)
	if !ok || tokenLabel == "" {
		return nil, &SignerAdapterError{Message: "PKCS#11 token label must be non-empty"}
	}
	userPIN, ok := options.UserPIN.(string)
	if !ok || userPIN == "" {
		return nil, &SignerAdapterError{Message: "PKCS#11 user PIN must be non-empty"}
	}
	entries, valid := pkcs11ParseSpecs(options.KeySpecs)
	if !valid || len(entries) == 0 {
		return nil, &SignerAdapterError{Message: "PKCS#11 key specs must be a mapping"}
	}
	for _, entry := range entries {
		if entry.ref == nil || entry.spec == nil {
			return nil, &SignerAdapterError{Message: "invalid PKCS#11 key spec entry"}
		}
	}
	if options.LibLoader == nil {
		return nil, &SignerAdapterError{Message: "PKCS#11 native binding is not installed"}
	}
	if options.API == nil {
		return nil, &SignerAdapterError{Message: "PKCS#11 binding API is required"}
	}
	return &PKCS11TokenBackend{
		modulePath: modulePath,
		tokenLabel: tokenLabel,
		pin:        userPIN,
		specs:      entries,
		loadLib:    options.LibLoader,
		api:        options.API,
	}, nil
}

func (b *PKCS11TokenBackend) String() string {
	return "PKCS11TokenBackend(<PIN, session and private objects hidden>)"
}

func (b *PKCS11TokenBackend) spec(keyRef *KeyRef, role string) (*PKCS11KeySpec, error) {
	if keyRef == nil {
		return nil, &SignerAdapterError{Message: "PKCS#11 key reference is invalid"}
	}
	for _, entry := range b.specs {
		if entry.ref.KeyID == keyRef.KeyID && entry.ref.Version == keyRef.Version {
			if entry.spec.Role != role {
				return nil, &SignerAdapterError{Message: "PKCS#11 key reference is not provisioned"}
			}
			return entry.spec, nil
		}
	}
	return nil, &SignerAdapterError{Message: "PKCS#11 key reference is not provisioned"}
}

func pkcs11Close(session PKCS11Session) {
	defer func() { _ = recover() }()
	if session != nil {
		session.Close()
	}
}

func (b *PKCS11TokenBackend) open() (session PKCS11Session, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			session = nil
			err = &SignerAdapterError{Message: "PKCS#11 token unavailable"}
		}
	}()
	lib := b.loadLib(b.modulePath)
	if lib == nil || csIsNilValue(lib) {
		return nil, &SignerAdapterError{Message: "PKCS#11 token unavailable"}
	}
	tokens := lib.GetTokens(b.tokenLabel)
	var token PKCS11Token
	for _, candidate := range tokens {
		if candidate != nil && !csIsNilValue(candidate) {
			token = candidate
			break
		}
	}
	if token == nil {
		return nil, &SignerAdapterError{Message: "PKCS#11 token unavailable"}
	}
	session = token.Open(b.pin, false)
	if session == nil || csIsNilValue(session) {
		return nil, &SignerAdapterError{Message: "PKCS#11 token unavailable"}
	}
	return session, nil
}

func pkcs11MechanismName(mechanism any) string {
	if mechanism == nil {
		return ""
	}
	if text, ok := mechanism.(string); ok {
		return strings.ToUpper(text)
	}
	value := reflect.ValueOf(mechanism)
	for value.Kind() == reflect.Ptr || value.Kind() == reflect.Interface {
		if value.IsNil() {
			return ""
		}
		value = value.Elem()
	}
	if value.Kind() == reflect.Struct {
		if field := value.FieldByName("Name"); field.IsValid() && field.Kind() == reflect.String {
			return strings.ToUpper(field.String())
		}
	}
	if named, ok := mechanism.(interface{ MechanismName() string }); ok {
		return strings.ToUpper(named.MechanismName())
	}
	if stringer, ok := mechanism.(fmt.Stringer); ok {
		return strings.ToUpper(stringer.String())
	}
	return strings.ToUpper(fmt.Sprintf("%v", mechanism))
}

func (b *PKCS11TokenBackend) supportedMechanisms() (out []any, err error) {
	session, err := b.open()
	if err != nil {
		return nil, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			out = nil
			err = &SignerAdapterError{Message: "PKCS#11 token unavailable"}
		}
		pkcs11Close(session)
	}()
	token := session.Token()
	if token == nil || csIsNilValue(token) {
		return nil, &SignerAdapterError{Message: "PKCS#11 token unavailable"}
	}
	slot := token.Slot()
	if slot == nil || csIsNilValue(slot) {
		return nil, &SignerAdapterError{Message: "PKCS#11 token unavailable"}
	}
	mechanisms := slot.GetMechanisms()
	if mechanisms == nil {
		return []any{}, nil
	}
	return mechanisms, nil
}

func (b *PKCS11TokenBackend) findObject(session PKCS11Session, spec *PKCS11KeySpec, objectClass string) (obj PKCS11Object, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			obj = nil
			err = &SignerAdapterError{Message: "PKCS#11 key object unavailable"}
		}
	}()
	class := b.api.PrivateKeyClass
	if objectClass == "PUBLIC_KEY" {
		class = b.api.PublicKeyClass
	}
	attributes := map[string]any{
		b.api.AttributeClass: class,
		b.api.AttributeLabel: spec.Label,
		b.api.AttributeID:    append([]byte(nil), spec.ObjectID...),
	}
	objects := session.GetObjects(attributes)
	for _, candidate := range objects {
		if candidate != nil && !csIsNilValue(candidate) {
			return candidate, nil
		}
	}
	return nil, &SignerAdapterError{Message: "PKCS#11 key object unavailable"}
}

func (b *PKCS11TokenBackend) objectsAvailable(spec *PKCS11KeySpec) bool {
	session, err := b.open()
	if err != nil {
		return false
	}
	defer pkcs11Close(session)
	if _, err := b.findObject(session, spec, "PUBLIC_KEY"); err != nil {
		return false
	}
	if _, err := b.findObject(session, spec, "PRIVATE_KEY"); err != nil {
		return false
	}
	return true
}

// Capability reports whether the token advertises the role mechanism and
// exposes both key objects. Any failure is a false capability, never a panic.
func (b *PKCS11TokenBackend) Capability(keyRef *KeyRef, role string) (bool, error) {
	spec, err := b.spec(keyRef, role)
	if err != nil {
		return false, nil
	}
	if spec.Mechanism == nil {
		return false, nil
	}
	supported, err := b.supportedMechanisms()
	if err != nil {
		return false, nil
	}
	want := "EDDSA"
	if role != "classical" {
		want = "ML_DSA"
	}
	found := false
	for _, mechanism := range supported {
		if pkcs11MechanismName(mechanism) == want {
			found = true
			break
		}
	}
	if !found {
		return false, nil
	}
	if !b.objectsAvailable(spec) {
		return false, nil
	}
	return true, nil
}

// Health reports whether a token session can be opened.
func (b *PKCS11TokenBackend) Health() (bool, error) {
	session, err := b.open()
	if err != nil {
		return false, nil
	}
	pkcs11Close(session)
	return true, nil
}

func (b *PKCS11TokenBackend) publicFor(keyRef *KeyRef, role string) (out []byte, err error) {
	spec, err := b.spec(keyRef, role)
	if err != nil {
		return nil, err
	}
	session, err := b.open()
	if err != nil {
		return nil, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			out = nil
			err = &SignerAdapterError{Message: "PKCS#11 public key unavailable"}
		}
		pkcs11Close(session)
	}()
	obj, err := b.findObject(session, spec, "PUBLIC_KEY")
	if err != nil {
		return nil, err
	}
	point := obj.GetAttribute(b.api.AttributeECPoint)
	raw, ok := point.([]byte)
	if !ok {
		return nil, &SignerAdapterError{Message: "PKCS#11 public key is malformed"}
	}
	// PKCS#11 returns the Ed25519 point wrapped in a DER OCTET STRING.
	if len(raw) == 34 && raw[0] == 0x04 && raw[1] == 0x20 {
		return append([]byte(nil), raw[2:]...), nil
	}
	if len(raw) == 32 {
		return append([]byte(nil), raw...), nil
	}
	return nil, &SignerAdapterError{Message: "PKCS#11 public key has wrong length"}
}

// PublicBytes returns the raw Ed25519 public key for keyRef.
func (b *PKCS11TokenBackend) PublicBytes(keyRef *KeyRef) ([]byte, error) {
	for _, role := range []string{"classical", "pqc"} {
		raw, err := b.publicFor(keyRef, role)
		if err == nil {
			return raw, nil
		}
		var signerErr *SignerAdapterError
		if !errors.As(err, &signerErr) {
			return nil, err
		}
	}
	return nil, &SignerAdapterError{Message: "PKCS#11 public key unavailable"}
}

func pkcs11BuildMechanism(api *PKCS11API, value int) (result any, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = nil
			err = errors.New("pkcs11 mechanism call failed")
		}
	}()
	if api.Mechanism == nil {
		return nil, errors.New("pkcs11 mechanism unavailable")
	}
	return api.Mechanism(value), nil
}

// Sign signs message through the pinned private key object.
func (b *PKCS11TokenBackend) Sign(keyRef *KeyRef, message []byte) (out []byte, err error) {
	if len(message) == 0 {
		return nil, &SignerAdapterError{Message: "PKCS#11 signing message must be non-empty"}
	}
	var spec *PKCS11KeySpec
	for _, role := range []string{"classical", "pqc"} {
		candidate, specErr := b.spec(keyRef, role)
		if specErr == nil {
			spec = candidate
			break
		}
		var signerErr *SignerAdapterError
		if !errors.As(specErr, &signerErr) {
			return nil, specErr
		}
	}
	if spec == nil || spec.Mechanism == nil {
		return nil, &SignerAdapterError{Message: "PKCS#11 key reference is not provisioned"}
	}
	mechanism, mechErr := pkcs11BuildMechanism(b.api, *spec.Mechanism)
	if mechErr != nil {
		return nil, &SignerAdapterError{Message: "PKCS#11 signing failed"}
	}
	session, err := b.open()
	if err != nil {
		return nil, err
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			out = nil
			err = &SignerAdapterError{Message: "PKCS#11 signing failed"}
		}
		pkcs11Close(session)
	}()
	obj, err := b.findObject(session, spec, "PRIVATE_KEY")
	if err != nil {
		return nil, err
	}
	signature := obj.Sign(append([]byte(nil), message...), mechanism)
	raw, ok := signature.([]byte)
	if !ok || len(raw) == 0 {
		return nil, &SignerAdapterError{Message: "PKCS#11 returned no signature"}
	}
	return append([]byte(nil), raw...), nil
}

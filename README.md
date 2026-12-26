# AlgoVoi Bubble production overlays (Go port)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Go 1.26.1](https://img.shields.io/badge/Go-1.26.1-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![Bubble core v1.0.1](https://img.shields.io/badge/Bubble%20core-v1.0.1-238636)](https://github.com/chopmob-cloud/algovoi-bubble/releases/tag/v1.0.1)
[![Tag v0.1.2](https://img.shields.io/github/v/tag/chopmob-cloud/algovoi-bubble-production-go?label=tag)](https://github.com/chopmob-cloud/algovoi-bubble-production-go/releases/tag/v0.1.2)

Go port of the `algovoi-bubble-production` 0.1.2 control overlay. It consumes
the pinned AlgoVoi Bubble v1.0.1 core without changing the ERA KDF, the seal
format, or the independent destruction path. Modules carry the same names as
the Python reference. The Go core ports the ten v1.0.0 modules and the v1.0.1
`era_destroy` module under `core/`, and `era_vault` exports both the legacy
share-derived functions and the custodian-bound `TerminalEraVault`;
`RunEraFlow` accepts an optional `TerminalCustodian` for the custodian-bound
checks.

**Status:** 0.1.2. Tagged `v0.1.2`.

## Terminal era path

`TerminalEraVault` keeps per-era keys only inside an injected
`EraDestroyCustodian` (`destroy` is terminal only with a real non-exportable
custodian and no restorable key backup). The store directory holds a random
store id, the era numbers and pending/destroyed tombstones, never key
material. `ReferenceCustodian` is an in-process test double and must be
constructed with `AllowInsecureSandbox: true`.

## Binding

- Core source commit `da3bfef5aa67e67dfbf50ac3f0cd66c77f6cc530`
- Core tag point `c6ee5bac64cd466317650e0c80614005a11085db` (v1.0.1)
- Core wheel sha256 `c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`
- Core `src` digest `b20ffb376701d8adc9f1547c6830799993163932a6dc975dd81231679140c4fc`

## Build and test

Requires Go 1.26.1.

```sh
go test ./...
go vet ./...
```

## Package layout

The root package is `bubbleproduction` (module path
`github.com/chopmob-cloud/algovoi-bubble-production-go`); the frozen Bubble
core primitives live in the `core` subpackage
(`github.com/chopmob-cloud/algovoi-bubble-production-go/core`).

```go
package main

import (
    "fmt"

    bubbleproduction "github.com/chopmob-cloud/algovoi-bubble-production-go"
    "github.com/chopmob-cloud/algovoi-bubble-production-go/core"
)

func main() {
    text, err := core.Dumps(map[string]any{"b": 1, "a": "x"})
    if err != nil {
        panic(err)
    }
    fmt.Println(text) // {"a": "x", "b": 1}
    _ = bubbleproduction.ProductionSuite
}
```

Root modules: `amphibious_quorum`, `audit_log`, `broker_client`,
`broker_launcher`, `broker_service`, `ceremony`, `ceremony_launcher`,
`ceremony_worker`, `composite_signer`, `era_production_flow`, `era_vault`,
`germline_soma`, `key_store`, `metrics_http`, `pkcs11_backend`,
`production_common`, `production_metrics`, `production_profile`, `rotation`,
`signer_adapter`, `surfacing`, `tls_channel`, `tls_der`, `tls_revocation`,
`transport_tls`, `witness`, `witness_client`, `witness_launcher`,
`witness_service` and `write_all`.

`core` contains `bubble_life`, `bytes` helpers, `canon`, `chain_context`,
`epoch_store`, `era_custody`, `era_destroy`, `era_kdf`, `era_verify`,
`shamir_split` and `sign_binding`.

## Deviations from the Python reference

- **Rotation state MAC binds item records:** the Go `RotationManager`
  authenticates `plan_id`, the sorted `expected_items` list and every item
  record keyed by its id (`habitat`, `new_blob`, `old_blob`). A rotation state
  written by Python 0.1.0, 0.1.1 or 0.1.2 (whose MAC covers only `plan_id` and
  `expected_items`) is refused as `rotation expected item set is
  unauthenticated` and cannot be resumed in Go; there is no automatic
  migration. Python 0.1.0, 0.1.1 and 0.1.2 likewise refuse a state written by
  this port. `scripts/make_fixtures.py` writes the bound MAC into the rotation
  fixture it generates so the port's fixtures remain loadable. The reference
  broker launcher always passes `allowedUids`, which the Unix-socket broker
  refuses, so that launcher cannot start by design and fails closed.
- **Numbers in canonical JSON:** Go distinguishes integers from `float64`.
  Integer payload values serialise as Python integers; `float64` and
  `core.PyFloat` serialise through Python float `repr` rules. `core.Loads`
  returns integer tokens as `int64` (or `*big.Int`) and float tokens as
  `core.PyFloat`.
- **Concurrency and synchronous clients:** Go servers and clients use Go
  goroutines and net listeners rather than JavaScript promises and Node
  helper-process shims. CLI entry points are ordinary Go functions/Mains.
- **Memory locking:** the witness and broker launchers fail closed on POSIX
  with `memory locking failed; refusing to start` when `mlockall` is required;
  setting `BUBBLE_WITNESS_MEMLOCK=0` or `BUBBLE_BROKER_MEMLOCK=0` starts
  without memory locking. The Go port does not invoke `mlockall` itself.
- **TLS and revocation:** Go's `crypto/tls` is pinned to TLS 1.3 with mTLS and
  session-ticket resumption disabled. OCSP/CRL DER handling uses the port's
  own DER codec and supports RSA PKCS#1 v1.5, ECDSA and Ed25519 signatures;
  unsupported key or signature types fail closed. OCSP failure never falls
  back to CRL.
- **Locks:** the witness uses an exclusive sidecar `<state>.lock.go`; the
  ceremony `<state>.lock` marker is held with an OS file lock (`flock` on Unix,
  `LockFileEx` on Windows) plus an in-process per-path mutex. `WithStoreLock`
  serialises goroutines and cooperating processes and is not reentrant in Go;
  callers must not nest it on the same store root. Unix socket transport is
  available on Unix; on Linux `allowed_uids` is enforced with `SO_PEERCRED`,
  other non-Windows Unix platforms refuse non-empty `allowed_uids` fail-closed,
  and Windows refuses AF_UNIX.
- **Key files:** private key files must be owner-only on POSIX; tests copy key
  fixtures into a temporary directory with mode 0600 where needed.
- **PKCS#11:** the backend is defined over injected interfaces. A real PKCS#11
  module is not bundled and the native loader fails closed when no loader is
  installed; no cgo binding is used.
- **Ceremony worker:** the default worker command is the current executable
  with the `--algovoi-ceremony-worker` marker. An embedding binary must call
  `RunCeremonyWorkerCLI(os.Args[1:])` before normal startup, or supply an
  explicit `WorkerCommand`.

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category — [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-bubble`](https://github.com/chopmob-cloud/algovoi-bubble): the Bubble v1.0.1 protocol reference release
- [`algovoi-bubble-production`](https://github.com/chopmob-cloud/algovoi-bubble-production): the Python reference this port is bound to
- [`algovoi-bubble-production-ts`](https://github.com/chopmob-cloud/algovoi-bubble-production-ts): the completed TypeScript sibling port
- [`algovoi-bubble-production-rust`](https://github.com/chopmob-cloud/algovoi-bubble-production-rust): the completed Rust sibling port
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): Public security advisories for AlgoVoi software and services
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): Security composition core for agentic commerce
- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath

_Foundation: [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone) (Keystone L2 SDK), [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate) (JCS substrate)._
<!-- related:end -->

## License

Apache-2.0. See `LICENSE`.

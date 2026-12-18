# Account Kernel

## Purpose

The goal is to make authorization explicit, modular, and replay-safe while keeping the `accounts` namespace outside Cougr's frozen `1.0` stable contract.

## Core Model

The account subsystem is now organized around:

- `AccountKernel`
  - the orchestrator that runs signer verification, policy checks, and replay protection
- signer interfaces
  - `AccountSigner`
  - base implementations: direct owner auth, session auth, secp256r1 passkey auth
- policy interfaces
  - generic `Policy<C>`
  - base implementations for intent expiry, session enforcement, active device checks, and guardian checks
- signed intent schema
  - `SignedIntent`, `SignerRef`, `IntentProof`
- structured auth results
  - `AuthResult`, `AuthMethod`

## Signed Intent Schema

`SignedIntent` binds:

- target account
- signer reference
- action payload
- nonce
- expiry
- deterministic `action_hash`
- proof material

`action_hash` is SHA-256 over the following byte sequences concatenated in order.

| Field | Encoding |
| --- | --- |
| Domain tag | The 15 ASCII bytes `cougr.intent.v1`, with no terminator. |
| Account | `SignedIntent.account` as `SCVal` XDR (`SCV_ADDRESS`). |
| Contract | `env.current_contract_address()` as `SCVal` XDR (`SCV_ADDRESS`). |
| `nonce` | 8-byte unsigned integer, big-endian. |
| `expires_at` | 8-byte unsigned Unix timestamp in seconds, big-endian. |
| `signer.kind` | 4-byte unsigned integer, big-endian (`0` direct, `1` session, `2` passkey). |
| `signer.session_key_id` | 32 raw bytes. Direct and passkey constructors supply 32 zero bytes. |
| `signer.label` | `SCVal` XDR (`SCV_SYMBOL`). Direct and session constructors supply the empty symbol. |
| `action.system_name` | `SCVal` XDR (`SCV_SYMBOL`). |
| `action.data` | Raw bytes through the end of the input, with no length prefix or padding. |

Use binary XDR, including the `SCVal` discriminant for each address and symbol.
Symbol XDR includes a 4-byte big-endian length, the symbol's ASCII bytes, and
zero padding to a 4-byte boundary. The proof and network ID are outside the hash input.
The Beta Rust `SignedIntent` constructors and `recompute_hash` use the active
contract context to resolve the contract address.

## Replay Protection

Cougr uses two replay domains:

- per-account nonce tracking for direct owner auth and passkey auth
- per-session nonce tracking for session intents

The replay implementation lives in:

- [src/accounts/replay.rs](../src/accounts/replay.rs)
- [src/accounts/storage.rs](../src/accounts/storage.rs)

## Session Model

Session state now includes:

- unique `key_id`
- scoped allowed actions
- operation budget
- expiration timestamp
- `next_nonce`

Session enforcement requires all of:

- session exists
- action is in scope
- session is not expired
- operation budget remains
- intent nonce matches `next_nonce`

On success the session consumes one operation and advances `next_nonce`.

## Signers

Current base signer implementations:

- direct owner signer
  - uses `require_auth`
- session signer
  - explicit non-fallback session path evaluated by the kernel
- secp256r1 passkey signer
  - verifies signatures against registered passkeys
  - once the account has at least one registered device, `authorize_passkey` also requires the passkey's bound device to be active (`ActiveDevicePolicy`) and updates `last_used` on success

## Passkey-device binding

Passkeys (`Secp256r1Storage`, keyed by label) and device records (`DeviceManager` /
`DeviceStorage`, keyed by `key_id`) are linked by a deterministic id:

`device_key_id = SHA-256(passkey_public_key_bytes)`

Register the device with `DeviceManager::register_passkey_device` (or
`register_device` with the id from `passkey_device_key_id`). The binding is
opt-in for backward compatibility: accounts with no registered devices keep
authorizing passkeys as
before, even if a device policy is stored. Once an account has at least one
registered device, passkey intents are rejected unless the passkey's bound
device is active. This means revoking a device (or letting `auto_revoke_after`
expire it) blocks that device's passkey, and re-registering restores access.
A registered passkey with no matching device entry is also rejected at that
point.

Note: when the binding is active, successful passkey authorization performs an
extra device `last_used` storage write.

## Policies

The policy layer is intentionally reusable across account features.

Current base policies:

- `IntentExpiryPolicy`
- `SessionPolicy`
- `ActiveDevicePolicy`
- `GuardianPolicy`

This is how device and recovery support now live under the same policy model instead of ad hoc checks.

## Recovery Approvals

A guardian's approval counts toward the recovery threshold only while that address is still a guardian. `RecoverableAccount::execute_recovery` checks every recorded approval against the guardian list at execution time, so removing a guardian during the timelock, for example a compromised one, also withdraws their approval.

The approval itself stays on the `RecoveryRequest`. If the same address is added back as a guardian before execution, its earlier approval counts again.

## Auth Results

`AuthResult` returns structured information instead of only `Result<(), AccountError>`.

Current fields:

- method used
- nonce consumed
- session key id, when applicable
- remaining operations, when applicable

## Integration Note

The account kernel is now consumed through the curated `accounts` / `auth`
surface directly.

The previous `GameWorld` wrapper was removed so `1.0.0` does not freeze an
extra orchestration layer. Authorization should be composed explicitly at the
application layer around `GameApp`, `SimpleWorld`, and the account primitives.

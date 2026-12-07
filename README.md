# FIPS 205 Authenticator for IOTA

A post-quantum [IOTA Account Abstraction (AA)](https://docs.iota.org/developer/account-abstraction/) authenticator using [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) for transaction authentication, along with a companion Rust CLI for key management and signing.

## Overview

This project provides two components:

1. **Move Authenticator** (`sources/`) — An on-chain IOTA AA module that verifies SLH-DSA signatures against the transaction digest.
2. **Rust CLI** (`cli/`) — An off-chain tool for generating keypairs and signing transaction digests.

### Supported Parameter Sets

| Parameter Set | Signature Size | Description |
|---|---|---|
| SLH-DSA-SHA2-128s | 7,856 bytes | Smaller signatures, more computation |
| SLH-DSA-SHA2-128f | 17,088 bytes | Larger signatures, faster verification |

Both use 32-byte public keys and SHA2-based hashing.

## Move Authenticator

### Dependencies

- [IOTA Framework](https://github.com/iotaledger/iota) (Account Abstraction and `SmartAccount` APIs)
- [fips205-move](https://github.com/alexsporn/fips205-move) (On-chain SLH-DSA verification)

### Build

```bash
iota move build
iota move test -i 100000000000   # SLH-DSA verification in Move needs a high gas limit
```

### Module: `fips205_authenticator::fips205_authenticator`

Accounts are IOTA [`SmartAccount`](https://github.com/iotaledger/iota/blob/develop/crates/iota-framework/packages/iota-framework/sources/account_abstraction/smart_account.move) objects (`iota::smart_account::SmartAccount`) configured with one of this module's authenticators. The owner's FIPS 205 public key is stored on the account as a dynamic field.

> Smart accounts require the `enable_smart_accounts` protocol feature (protocol version 42+, currently enabled on devnet/localnet only).

#### Structs

- **`PublicKeyFieldName`** — Dynamic field name marker for the public key on the `SmartAccount`.

#### Account Creation

- **`create(public_key, package_metadata, module_name, function_name, ctx) -> address`**
  Creates a new `SmartAccount` via `smart_account::builder_v1` with the specified authenticator function and public key. Returns the account address. Aborts if the public key is not 32 bytes.

- **`create_slh_dsa_sha2_128s(public_key, package_metadata, ctx) -> address`**
  Entry function helper that creates an account with the SLH-DSA-SHA2-128s authenticator.

- **`create_slh_dsa_sha2_128f(public_key, package_metadata, ctx) -> address`**
  Entry function helper that creates an account with the SLH-DSA-SHA2-128f authenticator.

#### Public Key Management

These use the `SmartAccount` admin API and abort unless the transaction sender is the account itself.

- **`attach_public_key(account, public_key, ctx)`**
  Attaches a public key to an account. Aborts if a key is already attached.

- **`rotate_public_key(account, public_key, ctx) -> vector<u8>`**
  Replaces the public key on an account. Returns the previous key. Aborts if no key is attached.

- **`detach_public_key(account, ctx) -> vector<u8>`**
  Removes and returns the public key from an account. Aborts if no key is attached. Rotate to a different authenticator (`smart_account::rotate_auth_function_ref_v1`) first, or the account can no longer authenticate.

- **`has_public_key(account) -> bool`**
  Returns whether a public key is attached to the account.

- **`borrow_public_key(account) -> &vector<u8>`**
  Returns a reference to the stored public key.

#### Migrating a claimed account from Ed25519

- **`migrate_from_builtin_slh_dsa_sha2_128s(account, public_key, key_proof, package_metadata, ctx) -> PublicKey`**
- **`migrate_from_builtin_slh_dsa_sha2_128f(account, public_key, key_proof_r_fors, key_proof_ht, package_metadata, ctx) -> PublicKey`**

Move a `SmartAccount` that uses the built-in authenticator to FIPS 205 while keeping its address. Such an account can come from a `ClaimAccount` transaction (for example on an existing Ed25519 address) or from `smart_account_builtin_authenticator::builder_v1`. In one call, these functions:

1. verify `key_proof`, a FIPS 205 signature by the new key over `b"fips205_authenticator::key_proof::v1"` with the account address as context (`fips205-cli prove`), so an attached key can't be one whose secret key you don't hold;
2. attach the FIPS 205 public key;
3. rotate to the FIPS 205 authenticator via `smart_account_builtin_authenticator::rotate_to_custom_authenticator_v1`, which detaches and returns the built-in (e.g. Ed25519) key.

The transaction must be sent by the account itself, authenticated with its current built-in key. The key proof is bound to the account but not to a network or transaction. Replaying it can only attach the same key to the same account, so this is harmless.

`./migrate_account.sh <128s|128f> <claimed-address>` runs the whole flow with the `iota` CLI. It needs the address's Ed25519 key in the local keystore. The claim itself has to be done beforehand with the SDK, because the CLI has no `ClaimAccount` command yet.

#### Authenticators

- **`authenticate_slh_dsa_sha2_128s(account, signature, auth_ctx, ctx)`**
  Verifies an SLH-DSA-SHA2-128s signature over the transaction digest (`ctx.digest()`), using the account address as the FIPS 205 context string.

- **`authenticate_slh_dsa_sha2_128f(account, sig_r_fors, sig_ht, auth_ctx, ctx)`**
  Verifies an SLH-DSA-SHA2-128f signature over the transaction digest (`ctx.digest()`), using the account address as the FIPS 205 context string. The signature is split into `sig_r_fors` (3,712 bytes) and `sig_ht` (13,376 bytes) to fit the auth-call-arg size limit.

Both authenticator functions are marked with `#[authenticator]` and abort with a descriptive error if verification fails. The account address is used as the FIPS 205 context string for domain separation, which binds each signature to a specific account and prevents cross-account replay attacks.

### Usage

To create an account using the entry function helper:

```move
use fips205_authenticator::fips205_authenticator;

// Using the entry helper (recommended)
let account_address = fips205_authenticator::create_slh_dsa_sha2_128s(
    public_key_bytes,
    &package_metadata,
    ctx,
);

// Or using the generic create function
let account_address = fips205_authenticator::create(
    public_key_bytes,
    &package_metadata,
    ascii::string(b"fips205_authenticator"),
    ascii::string(b"authenticate_slh_dsa_sha2_128s"),
    ctx,
);
```

## Rust CLI

A companion tool for off-chain key generation, signing, and verification.

### Build

```bash
cd cli
cargo build --release
```

### Commands

#### `keygen` — Generate a new SLH-DSA keypair

```bash
fips205-cli keygen -p 128s -o ./keys
```

| Flag | Description | Default |
|---|---|---|
| `-p, --param` | Parameter set (`128s` or `128f`) | `128s` |
| `-o, --output` | Output directory for key files | `.` |

Generates `public_key.bin` and `secret_key.bin` in the output directory, and prints the hex-encoded public key.

#### `sign` — Sign a transaction digest

```bash
fips205-cli sign -d <tx-digest-hex> -s ./keys/secret_key.bin -a <account-address-hex> -p 128s
```

| Flag | Description | Default |
|---|---|---|
| `-d, --digest` | Hex-encoded transaction digest (32 bytes, optional `0x` prefix) | required |
| `-s, --secret-key` | Path to secret key file | required |
| `-a, --address` | Hex-encoded account address (32 bytes) used as FIPS 205 context | required |
| `-p, --param` | Parameter set (`128s` or `128f`) | `128s` |

Outputs the hex-encoded signature to stdout.

#### `prove` — Create a key proof for migration

```bash
fips205-cli prove -s ./keys/secret_key.bin -a <account-address-hex> -p 128s
```

| Flag | Description | Default |
|---|---|---|
| `-s, --secret-key` | Path to secret key file | required |
| `-a, --address` | Hex-encoded address (32 bytes) of the account the key will be attached to | required |
| `-p, --param` | Parameter set (`128s` or `128f`) | `128s` |

Signs `fips205_authenticator::key_proof::v1` with the account address as context. The output has the same format as `sign`: one line for 128s and two lines (`r_fors`, `ht`) for 128f. Pass it as the `key_proof` argument(s) of `migrate_from_builtin_slh_dsa_sha2_*`.

#### `verify` — Verify a signature locally

```bash
fips205-cli verify -d <tx-digest-hex> --signature <sig-hex> -k ./keys/public_key.bin -a <account-address-hex> -p 128s
```

| Flag | Description | Default |
|---|---|---|
| `-d, --digest` | Hex-encoded transaction digest (32 bytes, optional `0x` prefix) | required |
| `--signature` | Hex-encoded signature | required |
| `-k, --public-key` | Path to public key file | required |
| `-a, --address` | Hex-encoded account address (32 bytes) used as FIPS 205 context | required |
| `-p, --param` | Parameter set (`128s` or `128f`) | `128s` |

Prints `Signature is VALID` on success, or `Signature is INVALID` and exits with code 1 on failure.

### End-to-End Example

```bash
# Generate a keypair
fips205-cli keygen -p 128s -o ./keys

# Create the account on-chain (returns the account address)
# ACCOUNT_ADDR=0x...

# Sign a transaction digest with the account address as context
SIG=$(fips205-cli sign -d 0x<tx-digest> -s ./keys/secret_key.bin -a $ACCOUNT_ADDR)

# Verify locally
fips205-cli verify -d 0x<tx-digest> --signature "$SIG" -k ./keys/public_key.bin -a $ACCOUNT_ADDR
```

The hex-encoded public key from `keygen` is what you pass as `public_key` when calling `fips205_authenticator::create` on-chain. The hex-encoded signature from `sign` is what you provide as the `signature` argument in the authenticator transaction.

## Compatibility

The account address (32 bytes) is used as the FIPS 205 context string for domain separation, binding each signature to a specific account. Both the CLI and the Move authenticator use `verify_with_context` with the account address bytes. The FIPS 205 "pure" message wrapping is: `M' = 0x00 || len(ctx) || ctx || msg`.

## License

Apache-2.0

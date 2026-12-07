# FIPS 205 Authenticator for IOTA

A post-quantum [IOTA Account Abstraction (AA)](https://docs.iota.org/developer/account-abstraction/) authenticator using [FIPS 205 (SLH-DSA)](https://csrc.nist.gov/pubs/fips/205/final) for transaction authentication, along with a companion Rust CLI for key management and signing.

## Overview

This project provides:

1. **Move Authenticator** (`sources/`) — An on-chain module that creates IOTA `SmartAccount`s authenticated by SLH-DSA signatures over the transaction digest, and migrates existing (e.g. claimed Ed25519) smart accounts to FIPS 205.
2. **Rust CLI** (`cli/`) — An off-chain tool for generating keypairs, signing transaction digests and creating key proofs.
3. **Helper scripts** — Shell scripts that deploy the package, create or migrate accounts and send transactions with the `iota` CLI.

### Status and limitations

> **Accounts using these authenticators can't currently send transactions on devnet.**
> Verifying an SLH-DSA signature in Move costs far more than the gas an authenticator may use.
> On devnet, `max_auth_gas` is 1,000,000 nanos (0.001 IOTA), and a larger gas budget doesn't raise it.
> One SLH-DSA-SHA2-128s verification costs about 0.18 IOTA (measured on devnet), roughly 180 times that limit, even though [fips205-move](https://github.com/alexsporn/fips205-move) is heavily optimized for gas.
> A transaction signed with FIPS 205 is therefore rejected with "the Move authenticators ran out of `max_auth_gas`".
>
> This needs either a native SLH-DSA verification function in the IOTA framework or a much higher `max_auth_gas`. Until then, use a localnet with a raised `max_auth_gas`.
> **Don't migrate an account you care about on a public network.** After the migration it can no longer authenticate.

Requirements:

- An `iota` CLI built for protocol version 42 or later (1.38.0-alpha or later). Older CLIs don't include `iota::smart_account`.
- A network with `enable_smart_accounts` (and, for claiming existing addresses, `enable_claim_account_transaction`) turned on. Currently that's devnet and localnet only.
- For publishing with recent CLIs, a `grpc` URL configured for the environment in `client.yaml` (devnet: `https://grpc.devnet.iota.cafe:443`).

### Supported Parameter Sets

| Parameter Set | Signature Size | Description |
|---|---|---|
| SLH-DSA-SHA2-128s | 7,856 bytes | Smaller signatures, slower signing |
| SLH-DSA-SHA2-128f | 17,088 bytes | Larger signatures, faster signing (verification is not cheaper) |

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

> Smart accounts require the `enable_smart_accounts` protocol feature (protocol version 42+, currently enabled on devnet and localnet only). See [Status and limitations](#status-and-limitations).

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

`./migrate_account.sh <128s|128f> <claimed-address>` runs the whole flow with the `iota` CLI (see [Helper scripts](#helper-scripts)). It needs the address's Ed25519 key in the local keystore.

The address must already be claimed. A `ClaimAccount` transaction turns an existing address into a shared `SmartAccount` at the same address, using the built-in authenticator and the address's key. The `iota` CLI (as of 1.38.0-alpha) has no command for this, so build it with the Rust SDK (`iota-sdk-types` 1.1.0 with the `unstable` feature). Use `TransactionKind::new_claim_account(ClaimAccountTransaction::new_smart_account(SmartAccountClaim { public_key_scheme, public_key_raw_bytes }))`, sent by the address being claimed. Then sign it with `iota keytool sign` and submit it with `iota client execute-signed-tx`.

> **Gas:** the migration verifies the key proof on-chain, which costs about 0.18 IOTA of computation for 128s. More importantly, check [Status and limitations](#status-and-limitations) first: on networks where `max_auth_gas` is too low, the migrated account can't authenticate afterwards.

#### Authenticators

- **`authenticate_slh_dsa_sha2_128s(account, signature, auth_ctx, ctx)`**
  Verifies an SLH-DSA-SHA2-128s signature over the transaction digest (`ctx.digest()`), using the account address as the FIPS 205 context string.

- **`authenticate_slh_dsa_sha2_128f(account, sig_r_fors, sig_ht, auth_ctx, ctx)`**
  Verifies an SLH-DSA-SHA2-128f signature over the transaction digest (`ctx.digest()`), using the account address as the FIPS 205 context string. The signature is split into `sig_r_fors` (3,712 bytes) and `sig_ht` (13,376 bytes) to fit the auth-call-arg size limit.

Both authenticator functions are marked with `#[authenticator]` and abort with a descriptive error if verification fails. The account address is used as the FIPS 205 context string for domain separation, which binds each signature to a specific account and prevents cross-account replay attacks.

### Tests

`tests/fips205_authenticator_tests.move` covers the following:

- claiming an address (with the framework's `claim_account_v1_for_testing`) and migrating it to FIPS 205;
- migration aborting for a wrong sender, an already-migrated account or a malformed key;
- verifying key proofs generated by `fips205-cli prove` (including rejection for another account or key).

The fixtures contain a real 128s key proof, so changing the key-proof message requires regenerating them.

```bash
iota move test -i 100000000000
```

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

The hex-encoded public key from `keygen` is what you pass as `public_key` when calling `fips205_authenticator::create` on-chain. The hex-encoded signature from `sign` is the authenticator's call argument: `signature` for 128s, or `sig_r_fors` and `sig_ht` (the two output lines) for 128f.

## Helper Scripts

The scripts use the `iota` CLI on your active environment and read `PACKAGE_ID` and `METADATA_ID` from `.env`.

| Script | Description |
|---|---|
| `deploy.sh` | Builds and publishes the package and writes `.env`. Edit `FUNDING_ADDRESS` first. |
| `create_account.sh [128s\|128f]` | Generates a keypair in `keys/<param>/`, creates a new FIPS 205 `SmartAccount` and requests faucet funds for it. |
| `migrate_account.sh <128s\|128f> <claimed-address>` | Migrates a claimed Ed25519 `SmartAccount` to FIPS 205, keeping its address. It refuses to overwrite existing keys. |
| `transfer_128s.sh <recipient> <amount>` | Sends IOTA from the 128s account, signing with SLH-DSA-SHA2-128s. |
| `transfer_128f.sh <recipient> <amount>` | Same for 128f, passing the signature as two arguments. |

`migrate_account.sh` and the transfer scripts honor `KEY_DIR` to use a key directory other than `keys/<param>/`, for example `KEY_DIR=keys/128s-migrated ./transfer_128s.sh 0x... 1000`.

Transactions from smart accounts carry a `MoveAuthenticator` instead of a plain signature. The scripts build it with `iota client sign --auth-call-args <args>` and submit it with `iota client execute-signed-tx`. Unlike `iota client serialized-tx --auth-call-args`, this also works for claimed addresses whose key is still stored as a plain key pair in the keystore.

## Compatibility

The account address (32 bytes) is used as the FIPS 205 context string for domain separation, binding each signature to a specific account. Both the CLI and the Move authenticator use `verify_with_context` with the account address bytes. The FIPS 205 "pure" message wrapping is: `M' = 0x00 || len(ctx) || ctx || msg`.

## License

Apache-2.0

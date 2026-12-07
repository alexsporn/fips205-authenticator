#!/usr/bin/env bash
set -euo pipefail

# Migrate a claimed SmartAccount from its built-in (Ed25519) authenticator to FIPS 205,
# keeping its address.
#
# Prerequisites:
#   - The address has already been claimed as a SmartAccount with a `ClaimAccount`
#     transaction (the `iota` CLI has no command for this yet; use the SDK).
#   - The address's Ed25519 key is in the local `iota` keystore.
#   - The address owns gas coins.
#   - The package is deployed (./deploy.sh) and .env holds PACKAGE_ID and METADATA_ID.
#
# In one transaction, signed with the account's current Ed25519 key via the built-in
# Move authenticator, this:
#   1. verifies a FIPS 205 key proof (proof of possession of the new secret key),
#   2. attaches the FIPS 205 public key,
#   3. rotates to the FIPS 205 authenticator, detaching the Ed25519 key.
#
# Afterwards every transaction must be signed with the FIPS 205 key
# (see transfer_128s.sh / transfer_128f.sh).

# === Configuration ===
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$SCRIPT_DIR/.env"
CLI="$SCRIPT_DIR/cli/target/release/fips205-cli"
GAS_BUDGET="${GAS_BUDGET:-5000000000}"

if [ $# -lt 2 ]; then
    echo "Usage: $0 <128s|128f> <claimed-account-address>"
    echo "  Keys are written to \$KEY_DIR (default: keys/<param>)."
    exit 1
fi

PARAM="$1"
ACCOUNT="$2"
KEY_DIR="${KEY_DIR:-$SCRIPT_DIR/keys/$PARAM}"

if [ "$PARAM" != "128s" ] && [ "$PARAM" != "128f" ]; then
    echo "ERROR: parameter set must be 128s or 128f"
    exit 1
fi

# Refuse to overwrite keys that may control another account
if [ -e "$KEY_DIR/secret_key.bin" ]; then
    echo "ERROR: $KEY_DIR/secret_key.bin already exists."
    echo "  Set KEY_DIR to a new directory, e.g.: KEY_DIR=keys/${PARAM}-migrated $0 $*"
    exit 1
fi

# Build CLI if not already built
if [ ! -f "$CLI" ]; then
    echo "Building fips205-cli..."
    (cd "$SCRIPT_DIR/cli" && cargo build --release)
fi

# === Check the account is a claimed SmartAccount ===
ACCOUNT_TYPE=$(iota client object "$ACCOUNT" --json | jq -r '.type // .data.type // empty')
if ! echo "$ACCOUNT_TYPE" | grep -q '::smart_account::SmartAccount$'; then
    echo "ERROR: $ACCOUNT is not a SmartAccount object (type: ${ACCOUNT_TYPE:-none})."
    echo "  Claim the address with a ClaimAccount transaction first."
    exit 1
fi

echo "Switching to account $ACCOUNT..."
iota client switch --address "$ACCOUNT"

# === Generate the FIPS 205 key and its key proof ===
echo ""
echo "Generating SLH-DSA-SHA2-${PARAM} keypair in $KEY_DIR..."
mkdir -p "$KEY_DIR"
KEYGEN_OUTPUT=$("$CLI" keygen --param "$PARAM" --output "$KEY_DIR")
echo "$KEYGEN_OUTPUT"
PK_HEX=$(echo "$KEYGEN_OUTPUT" | grep "Public key (hex):" | sed 's/.*Public key (hex): //')

echo ""
echo "Creating key proof for $ACCOUNT..."
PROOF_OUTPUT=$("$CLI" prove --secret-key "$KEY_DIR/secret_key.bin" --address "$ACCOUNT" --param "$PARAM")

if [ "$PARAM" = "128s" ]; then
    PROOF_ARGS=("0x$PROOF_OUTPUT")
else
    # 128f proofs are split at the FORS/HT boundary like 128f signatures
    PROOF_ARGS=("0x$(echo "$PROOF_OUTPUT" | sed -n '1p')" "0x$(echo "$PROOF_OUTPUT" | sed -n '2p')")
fi

# === Build the migration transaction ===
echo ""
echo "Building migration transaction..."
UNSIGNED_TX_BYTES=$(iota client call \
    --package "$PACKAGE_ID" \
    --module fips205_authenticator \
    --function "migrate_from_builtin_slh_dsa_sha2_${PARAM}" \
    --args "$ACCOUNT" "0x$PK_HEX" "${PROOF_ARGS[@]}" "$METADATA_ID" \
    --gas-budget "$GAS_BUDGET" \
    --serialize-unsigned-transaction)

# === Sign with the current Ed25519 key for the built-in authenticator ===
# The built-in authenticator expects `flag || signature || pubkey` over the transaction's
# intent message, which is exactly the serialized signature `keytool sign` produces.
echo "Signing with the account's current (built-in) key..."
BUILTIN_SIG_B64=$(iota keytool sign --address "$ACCOUNT" --data "$UNSIGNED_TX_BYTES" --json | jq -r '.iotaSignature')
BUILTIN_SIG_HEX=$(echo "$BUILTIN_SIG_B64" | base64 -d | xxd -p | tr -d '\n')

# === Wrap it in a MoveAuthenticator and execute ===
# `iota client serialized-tx --auth-call-args` refuses addresses stored as plain key pairs,
# which a claimed address is. `iota client sign --auth-call-args` builds the MoveAuthenticator
# signature for any address, and `execute-signed-tx` submits it.
MOVE_AUTH_SIG=$(iota client sign --address "$ACCOUNT" --data "$UNSIGNED_TX_BYTES" \
    --auth-call-args "0x$BUILTIN_SIG_HEX" --json | jq -r '.iotaSignature')

echo ""
echo "Executing migration..."
iota client execute-signed-tx --tx-bytes "$UNSIGNED_TX_BYTES" --signatures "$MOVE_AUTH_SIG"

echo "$ACCOUNT" > "$KEY_DIR/address"
echo ""
echo "Done! $ACCOUNT now authenticates with SLH-DSA-SHA2-${PARAM}."
echo "Keys and address saved in $KEY_DIR."

// Copyright (c) 2025 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

/// This module implements an IOTA `SmartAccount` authenticator using FIPS 205 (SLH-DSA)
/// post-quantum digital signatures for transaction authentication.
///
/// Accounts are `iota::smart_account::SmartAccount` objects; the owner's FIPS 205 public key
/// is stored as a dynamic field under `PublicKeyFieldName`.
///
/// It supports two parameter sets:
/// - SLH-DSA-SHA2-128s (small signatures, 7,856 bytes)
/// - SLH-DSA-SHA2-128f (fast verification, 17,088 bytes)
module fips205_authenticator::fips205_authenticator;

use iota::authenticator_function::{Self, AuthenticatorFunctionRefV1};
use iota::package_metadata::PackageMetadataV1;
use iota::public_key::PublicKey;
use iota::smart_account::{Self, SmartAccount};
use iota::smart_account_builtin_authenticator;
use std::ascii;

use fips205::slh_dsa_sha2_128s;
use fips205::slh_dsa_sha2_128f;

// === Errors ===

#[error(code = 0)]
const EPublicKeyAlreadyAttached: vector<u8> = b"Public key already attached.";
#[error(code = 1)]
const EPublicKeyMissing: vector<u8> = b"Public key missing.";
#[error(code = 2)]
const ESlhDsaSha2128sVerificationFailed: vector<u8> =
    b"SLH-DSA-SHA2-128s signature verification failed.";
#[error(code = 3)]
const ESlhDsaSha2128fVerificationFailed: vector<u8> =
    b"SLH-DSA-SHA2-128f signature verification failed.";
#[error(code = 4)]
const EInvalidPublicKeyLength: vector<u8> =
    b"Public key must be exactly 32 bytes (pk_seed || pk_root).";
#[error(code = 5)]
const EInvalidSigRForsLength: vector<u8> =
    b"sig_r_fors must be exactly 3,712 bytes (R || sig_fors).";
#[error(code = 6)]
const EInvalidSigHtLength: vector<u8> =
    b"sig_ht must be exactly 13,376 bytes (hypertree signature).";
#[error(code = 7)]
const EInvalidKeyProof: vector<u8> =
    b"The key proof is not a valid FIPS 205 signature by the public key for this account.";

// === Constants ===

const MODULE_NAME: vector<u8> = b"fips205_authenticator";
const AUTHENTICATE_SLH_DSA_SHA2_128S: vector<u8> = b"authenticate_slh_dsa_sha2_128s";
const AUTHENTICATE_SLH_DSA_SHA2_128F: vector<u8> = b"authenticate_slh_dsa_sha2_128f";

/// The message a key holder signs, with the account address as the FIPS 205 context string,
/// to prove possession of the private key before it is attached to an existing account.
/// It is not 32 bytes long, so it can never be mistaken for a transaction digest.
const KEY_PROOF_MESSAGE: vector<u8> = b"fips205_authenticator::key_proof::v1";

// === Structs ===

/// A dynamic field name for the account owner's FIPS 205 public key,
/// stored on the `SmartAccount`.
public struct PublicKeyFieldName has copy, drop, store {}

// === Public Functions ===

/// Create a new FIPS 205 `SmartAccount` with the given authenticator function and public key.
/// The key must be exactly 32 bytes (pk_seed || pk_root).
public fun create(
    public_key: vector<u8>,
    package_metadata: &PackageMetadataV1,
    module_name: ascii::String,
    function_name: ascii::String,
    ctx: &mut TxContext,
): address {
    assert_public_key_length(&public_key);

    let authenticator = authenticator_function::create_auth_function_ref_v1<SmartAccount>(
        package_metadata,
        module_name,
        function_name,
    );

    smart_account::builder_v1(authenticator, ctx)
        .with_field(PublicKeyFieldName {}, public_key)
        .build_v1()
}

/// Create a new FIPS 205 `SmartAccount` with the SLH-DSA-SHA2-128s authenticator and the given public key.
public entry fun create_slh_dsa_sha2_128s(
    public_key: vector<u8>,
    package_metadata: &PackageMetadataV1,
    ctx: &mut TxContext,
): address {
    create(
        public_key,
        package_metadata,
        ascii::string(MODULE_NAME),
        ascii::string(AUTHENTICATE_SLH_DSA_SHA2_128S),
        ctx,
    )
}

/// Create a new FIPS 205 `SmartAccount` with the SLH-DSA-SHA2-128f authenticator and the given public key.
public entry fun create_slh_dsa_sha2_128f(
    public_key: vector<u8>,
    package_metadata: &PackageMetadataV1,
    ctx: &mut TxContext,
): address {
    create(
        public_key,
        package_metadata,
        ascii::string(MODULE_NAME),
        ascii::string(AUTHENTICATE_SLH_DSA_SHA2_128F),
        ctx,
    )
}

// === Migration from the built-in authenticator ===
//
// A `SmartAccount` created by `ClaimAccount` (or `smart_account_builtin_authenticator::builder_v1`)
// is backed by the built-in authenticator and a standard IOTA key (e.g. Ed25519). These functions
// move such an account to FIPS 205 in a single call, keeping its address:
//
// 1. verify `key_proof`, a FIPS 205 signature over `KEY_PROOF_MESSAGE` with the account address as
//    context, so a key whose private half the caller doesn't hold can't lock the account;
// 2. attach the FIPS 205 public key;
// 3. rotate to the FIPS 205 authenticator, which detaches the built-in key.
//
// The transaction must be sent by the account itself, authenticated with its current built-in key.

/// Migrate a built-in-authenticator `SmartAccount` to the SLH-DSA-SHA2-128s authenticator.
/// Returns the detached built-in public key.
public fun migrate_from_builtin_slh_dsa_sha2_128s(
    account: &mut SmartAccount,
    public_key: vector<u8>,
    key_proof: vector<u8>,
    package_metadata: &PackageMetadataV1,
    ctx: &TxContext,
): PublicKey {
    assert_public_key_length(&public_key);
    assert!(
        verify_key_proof_slh_dsa_sha2_128s(account.account_address(), &public_key, &key_proof),
        EInvalidKeyProof,
    );

    let authenticator = authenticator_ref(package_metadata, AUTHENTICATE_SLH_DSA_SHA2_128S);
    migrate_from_builtin(account, public_key, authenticator, ctx)
}

/// Migrate a built-in-authenticator `SmartAccount` to the SLH-DSA-SHA2-128f authenticator.
/// Returns the detached built-in public key.
///
/// The 17,088-byte key proof is split like the authenticator's signature:
/// `key_proof_r_fors` (3,712 bytes) and `key_proof_ht` (13,376 bytes).
public fun migrate_from_builtin_slh_dsa_sha2_128f(
    account: &mut SmartAccount,
    public_key: vector<u8>,
    key_proof_r_fors: vector<u8>,
    key_proof_ht: vector<u8>,
    package_metadata: &PackageMetadataV1,
    ctx: &TxContext,
): PublicKey {
    assert_public_key_length(&public_key);
    assert!(
        key_proof_r_fors.length() == slh_dsa_sha2_128f::sig_r_fors_len(),
        EInvalidSigRForsLength,
    );
    assert!(key_proof_ht.length() == slh_dsa_sha2_128f::sig_ht_len(), EInvalidSigHtLength);
    assert!(
        verify_key_proof_slh_dsa_sha2_128f(
            account.account_address(),
            &public_key,
            &key_proof_r_fors,
            &key_proof_ht,
        ),
        EInvalidKeyProof,
    );

    let authenticator = authenticator_ref(package_metadata, AUTHENTICATE_SLH_DSA_SHA2_128F);
    migrate_from_builtin(account, public_key, authenticator, ctx)
}

// === Public Key Management ===
//
// These functions use the `SmartAccount` admin API, which aborts unless the
// transaction sender is the account itself.

/// Attach a FIPS 205 public key to the account.
/// The key must be exactly 32 bytes (pk_seed || pk_root).
public fun attach_public_key(account: &mut SmartAccount, public_key: vector<u8>, ctx: &TxContext) {
    assert!(!has_public_key(account), EPublicKeyAlreadyAttached);
    assert_public_key_length(&public_key);

    account.add_field(PublicKeyFieldName {}, public_key, ctx)
}

/// Replace the FIPS 205 public key attached to the account and return the previous one.
/// The new key must be exactly 32 bytes (pk_seed || pk_root).
public fun rotate_public_key(
    account: &mut SmartAccount,
    public_key: vector<u8>,
    ctx: &TxContext,
): vector<u8> {
    assert!(has_public_key(account), EPublicKeyMissing);
    assert_public_key_length(&public_key);

    account.rotate_field(PublicKeyFieldName {}, public_key, ctx)
}

/// Detach the FIPS 205 public key from the account and return it.
///
/// Rotate the account to a different authenticator first, otherwise the
/// account can no longer authenticate.
public fun detach_public_key(account: &mut SmartAccount, ctx: &TxContext): vector<u8> {
    assert!(has_public_key(account), EPublicKeyMissing);

    account.remove_field(PublicKeyFieldName {}, ctx)
}

// === View Functions ===

/// Check if the account has a FIPS 205 public key attached.
public fun has_public_key(account: &SmartAccount): bool {
    account.has_field(PublicKeyFieldName {})
}

/// Borrow the account's FIPS 205 public key.
public fun borrow_public_key(account: &SmartAccount): &vector<u8> {
    account.borrow_field(PublicKeyFieldName {})
}

// === Authenticators ===

/// SLH-DSA-SHA2-128s signature authenticator.
///
/// Verifies a FIPS 205 SLH-DSA-SHA2-128s signature over the transaction digest,
/// using the account address as the FIPS 205 context string for domain separation.
/// This binds signatures to a specific account, preventing cross-account replay.
#[authenticator]
public fun authenticate_slh_dsa_sha2_128s(
    account: &SmartAccount,
    signature: vector<u8>,
    _auth_ctx: &AuthContext,
    ctx: &TxContext,
) {
    assert!(has_public_key(account), EPublicKeyMissing);
    assert!(
        slh_dsa_sha2_128s::verify_with_context(
            ctx.digest(),
            &signature,
            borrow_public_key(account),
            &account.account_address().to_bytes(),
        ),
        ESlhDsaSha2128sVerificationFailed,
    );
}

/// SLH-DSA-SHA2-128f signature authenticator.
///
/// Verifies a FIPS 205 SLH-DSA-SHA2-128f signature over the transaction digest,
/// using the account address as the FIPS 205 context string for domain separation.
/// This binds signatures to a specific account, preventing cross-account replay.
///
/// The 17,088-byte signature is split at the natural FORS/HT boundary to stay
/// within the 16,384-byte auth-call-arg size limit without needing concatenation:
/// - `sig_r_fors`: R(16) || sig_fors(3,696) = 3,712 bytes
/// - `sig_ht`: hypertree signature = 13,376 bytes
#[authenticator]
public fun authenticate_slh_dsa_sha2_128f(
    account: &SmartAccount,
    sig_r_fors: vector<u8>,
    sig_ht: vector<u8>,
    _auth_ctx: &AuthContext,
    ctx: &TxContext,
) {
    assert!(has_public_key(account), EPublicKeyMissing);
    assert!(sig_r_fors.length() == slh_dsa_sha2_128f::sig_r_fors_len(), EInvalidSigRForsLength);
    assert!(sig_ht.length() == slh_dsa_sha2_128f::sig_ht_len(), EInvalidSigHtLength);
    assert!(
        slh_dsa_sha2_128f::verify_with_context_split(
            ctx.digest(),
            &sig_r_fors,
            &sig_ht,
            borrow_public_key(account),
            &account.account_address().to_bytes(),
        ),
        ESlhDsaSha2128fVerificationFailed,
    );
}

// === Package Functions ===

/// Attach `public_key` and rotate from the built-in authenticator to `authenticator`,
/// returning the detached built-in public key. The key proof must already be verified.
///
/// Aborts if the transaction sender is not the account, if a FIPS 205 key is already attached,
/// or if the account's authenticator is not the built-in one.
public(package) fun migrate_from_builtin(
    account: &mut SmartAccount,
    public_key: vector<u8>,
    authenticator: AuthenticatorFunctionRefV1<SmartAccount>,
    ctx: &TxContext,
): PublicKey {
    attach_public_key(account, public_key, ctx);
    smart_account_builtin_authenticator::rotate_to_custom_authenticator_v1(
        account,
        authenticator,
        ctx,
    )
}

/// Whether `key_proof` is an SLH-DSA-SHA2-128s signature by `public_key` over
/// `KEY_PROOF_MESSAGE`, with `account` as the FIPS 205 context string.
public(package) fun verify_key_proof_slh_dsa_sha2_128s(
    account: address,
    public_key: &vector<u8>,
    key_proof: &vector<u8>,
): bool {
    slh_dsa_sha2_128s::verify_with_context(
        &key_proof_message(),
        key_proof,
        public_key,
        &account.to_bytes(),
    )
}

/// Whether the split `key_proof_r_fors || key_proof_ht` is an SLH-DSA-SHA2-128f signature by
/// `public_key` over `KEY_PROOF_MESSAGE`, with `account` as the FIPS 205 context string.
public(package) fun verify_key_proof_slh_dsa_sha2_128f(
    account: address,
    public_key: &vector<u8>,
    key_proof_r_fors: &vector<u8>,
    key_proof_ht: &vector<u8>,
): bool {
    slh_dsa_sha2_128f::verify_with_context_split(
        &key_proof_message(),
        key_proof_r_fors,
        key_proof_ht,
        public_key,
        &account.to_bytes(),
    )
}

/// The message signed by a key proof.
public(package) fun key_proof_message(): vector<u8> {
    KEY_PROOF_MESSAGE
}

// === Private Functions ===

fun authenticator_ref(
    package_metadata: &PackageMetadataV1,
    function_name: vector<u8>,
): AuthenticatorFunctionRefV1<SmartAccount> {
    authenticator_function::create_auth_function_ref_v1<SmartAccount>(
        package_metadata,
        ascii::string(MODULE_NAME),
        ascii::string(function_name),
    )
}

fun assert_public_key_length(public_key: &vector<u8>) {
    assert!(public_key.length() == slh_dsa_sha2_128s::pk_len(), EInvalidPublicKeyLength);
}

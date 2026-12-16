//! Application-neutral identity and qualification verification.
//!
//! DeKYX answers one question: whether an issuer-backed subject satisfies a
//! policy in an exact scope and request context. It deliberately does not
//! decide credit, reserve collateral, clear obligations, or settle assets.

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_POINT,
    ristretto::{CompressedRistretto, RistrettoPoint},
    scalar::Scalar,
    traits::IsIdentity,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use thiserror::Error;
use zkfmi_crypto::{
    backend::{Ed25519Signer, MlDsa65Signer, MlDsa65Verifier},
    hybrid::signature::{HybridSignature, HybridSigner, HybridVerifier},
    key::KeyPurpose,
    suite::{Suite, SuiteId, ML_DSA_65_PK_BYTES, ML_DSA_65_SIG_BYTES},
    traits::{SecretBytes, Signer as _, Verifier as _},
};

mod custody;
pub mod pqc;
pub use custody::EncryptedCredentialWitness;

pub type Digest32 = [u8; 32];
pub type Identifier = [u8; 32];
pub const ZERO: [u8; 32] = [0; 32];
const CREDENTIAL_DOMAIN: &[u8] = b"DEKYX:CREDENTIAL:v3";
const ISSUANCE_REQUEST_DOMAIN: &[u8] = b"DEKYX:ISSUANCE-REQUEST:v2";
const ISSUANCE_PROOF_DOMAIN: &[u8] = b"DEKYX:ISSUANCE-PROOF:v2";
const STATUS_DOMAIN: &[u8] = b"DEKYX:STATUS-LIST:v2";
const CONTEXT_DOMAIN: &[u8] = b"DEKYX:PRESENTATION-CONTEXT:v1";
const PROOF_DOMAIN: &[u8] = b"DEKYX:ANONYMOUS-PRESENTATION:v1";
const PRESENTATION_DOMAIN: &[u8] = b"DEKYX:PRESENTATION-DIGEST:v2";
const QUALIFICATION_LEAF_DOMAIN: &[u8] = b"DEKYX:QUALIFICATION-LEAF:v1";
const QUALIFICATION_NODE_DOMAIN: &[u8] = b"DEKYX:QUALIFICATION-NODE:v1";
const BLINDING_GENERATOR_DOMAIN: &[u8] = b"DEKYX:SUBJECT-BLINDING-GENERATOR:v1";
const NULLIFIER_GENERATOR_DOMAIN: &[u8] = b"DEKYX:SCOPE-NULLIFIER-GENERATOR:v1";
/// A subject line is the stable identity of one holder inside one issuer, scope,
/// and policy. It deliberately excludes the issuer key epoch and the commitment
/// blinding so that an issuer key rotation or a re-issued credential with the
/// same subject secret continues the same line.
const SUBJECT_LINE_DOMAIN: &[u8] = b"DEKYX:SUBJECT-LINE:v2";

mod credential;
mod crypto;
mod error;
mod presentation;
mod registry;
mod verifier;

pub use credential::{
    Credential, CredentialIssuanceProof, CredentialIssuer, CredentialRequest, CredentialWitness,
    Qualification, QualificationProof, RevocationStatusList, SignatureBytes,
};
pub(crate) use crypto::{
    blinding_generator, canonical_qualifications, canonical_scalar, decompress_non_identity,
    decompress_point, digest_fields, issuance_challenge, issuer_key, nullifier_generator,
    proof_challenge, qualification_node,
};
pub use crypto::{qualification_proof, qualification_root};
pub use error::DeKyxError;
pub use presentation::{AnonymousPresentation, PresentationContext};
pub use registry::{
    IssuerDefinition, IssuerDirectory, IssuerDirectoryRecord, IssuerRegistry, IssuerStatus,
    SubjectKind,
};
pub use verifier::{
    DeKyxVerifier, EligibilityProvider, EligibilityRequirement, PqcDeKyxVerifier,
    PresentationLedger, VerifiedEligibility,
};

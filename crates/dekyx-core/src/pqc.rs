//! Post-quantum unlinkable identity commitments, Merkle cohort credentials,
//! scoped nullifiers, and zero-knowledge presentation proofs backed by
//! SHA-512 + SHAKE256 VOLE-in-the-head (`zkfmi-voleith`).
//!
//! Under `PqcMode::On`, `PqcPresentation` exposes **no** static `subject_commitment`
//! or credential serial number: it proves membership in an issuer-signed Merkle
//! cohort root in zero knowledge while deriving a deterministic scope-bound
//! nullifier, making presentations unlinkable across distinct scopes.

use crate::{DeKyxError, Digest32, EligibilityRequirement, Identifier, ZERO};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zkfmi_crypto::{
    hybrid::signature::{HybridSigner, HybridVerifier},
    key::KeyPurpose,
    mode::{DeploymentCryptoPolicy, ProofSecurity},
    pqc_proof::DEFAULT_PQC_PROOF_LEVEL,
    traits::{Signer as _, Verifier as _},
    voleith::{
        self,
        circuit::{Bit, Circuit, Core, Relation},
        gadgets::{
            bytes::{self, Byte},
            sha512::sha512,
        },
    },
};

const PQC_SUBJECT_DOMAIN: &[u8] = b"DEKYX:PQC-SUBJECT:v1";
const PQC_LEAF_DOMAIN: &[u8] = b"DEKYX:PQC-COHORT-LEAF:v1";
const PQC_NODE_DOMAIN: &[u8] = b"DEKYX:PQC-COHORT-NODE:v1";
const PQC_NULLIFIER_DOMAIN: &[u8] = b"DEKYX:PQC-NULLIFIER:v1";
const PQC_COHORT_SIG_DOMAIN: &[u8] = b"DEKYX:PQC-COHORT:v1";
const PQC_RELATION_DOMAIN: &[u8] = b"DEKYX:PQC-UNLINKABLE-PRESENTATION:v1";
const SECRET_BYTES: usize = 64;
const SALT_BYTES: usize = 64;
pub const MAX_COHORT_DEPTH: usize = 16;

/// Holder-local secret material for a post-quantum DeKYX subject.
/// Never derives Debug, Clone, or Serialize; zeroized on drop.
pub struct PqcSubjectWitness {
    subject_secret: [u8; SECRET_BYTES],
    salt: [u8; SALT_BYTES],
}

impl Drop for PqcSubjectWitness {
    fn drop(&mut self) {
        self.subject_secret.fill(0);
        self.salt.fill(0);
    }
}

impl PqcSubjectWitness {
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        let mut subject_secret = [0u8; SECRET_BYTES];
        let mut salt = [0u8; SALT_BYTES];
        while subject_secret == [0u8; SECRET_BYTES] {
            rng.fill_bytes(&mut subject_secret);
        }
        while salt == [0u8; SALT_BYTES] {
            rng.fill_bytes(&mut salt);
        }
        Self {
            subject_secret,
            salt,
        }
    }

    pub fn from_secrets(
        subject_secret: [u8; SECRET_BYTES],
        salt: [u8; SALT_BYTES],
    ) -> Result<Self, DeKyxError> {
        if subject_secret == [0u8; SECRET_BYTES] || salt == [0u8; SALT_BYTES] {
            return Err(DeKyxError::InvalidCredential);
        }
        Ok(Self {
            subject_secret,
            salt,
        })
    }

    /// Salted SHA-512 commitment to `subject_secret`, bound to `policy`.
    pub fn subject_commitment(
        &self,
        policy: &DeploymentCryptoPolicy,
    ) -> Result<[u8; 64], DeKyxError> {
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeKyxError::InvalidCredential)?;
        let policy_bytes = policy.encode().map_err(|_| DeKyxError::InvalidCredential)?;
        let mut hash = Sha512::new();
        hash.update(PQC_SUBJECT_DOMAIN);
        hash.update((policy_bytes.len() as u64).to_be_bytes());
        hash.update(&policy_bytes);
        hash.update(self.subject_secret);
        hash.update(self.salt);
        Ok(hash.finalize().into())
    }

    /// Deterministic scope-bound nullifier: unlinkable across distinct scopes
    /// even against a quantum adversary, yet prevents double-use within one scope.
    pub fn scoped_nullifier(
        &self,
        policy: &DeploymentCryptoPolicy,
        scope: &[u8],
    ) -> Result<[u8; 64], DeKyxError> {
        if scope.is_empty() || scope.len() > 256 {
            return Err(DeKyxError::InvalidAnonymousProof);
        }
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        let policy_bytes = policy
            .encode()
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        let mut hash = Sha512::new();
        hash.update(PQC_NULLIFIER_DOMAIN);
        hash.update((policy_bytes.len() as u64).to_be_bytes());
        hash.update(&policy_bytes);
        hash.update((scope.len() as u64).to_be_bytes());
        hash.update(scope);
        hash.update(self.subject_secret);
        Ok(hash.finalize().into())
    }
}

/// Private Merkle authentication path for a holder's membership in a `PqcCredentialCohort`.
pub struct PqcMembershipPath {
    pub siblings: Vec<[u8; 64]>,
    pub path_bits: Vec<bool>,
}

/// Issuer-signed Merkle root covering a cohort of eligible subjects.
///
/// Shared verbatim across all subjects in the cohort so presenting a cohort
/// credential reveals no individual `subject_commitment`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcCredentialCohort {
    pub policy: DeploymentCryptoPolicy,
    pub issuer_id: Identifier,
    pub cohort_id: Identifier,
    pub claims_digest: Digest32,
    pub valid_from: u64,
    pub valid_until: u64,
    pub tree_depth: u8,
    pub credential_root: Vec<u8>,
    pub issuer_signature: Vec<u8>,
}

fn cohort_leaf(
    policy_bytes: &[u8],
    issuer_id: &Identifier,
    cohort_id: &Identifier,
    claims_digest: &Digest32,
    valid_from: u64,
    valid_until: u64,
    subject_commitment: &[u8; 64],
) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(PQC_LEAF_DOMAIN);
    hash.update((policy_bytes.len() as u64).to_be_bytes());
    hash.update(policy_bytes);
    hash.update(issuer_id);
    hash.update(cohort_id);
    hash.update(claims_digest);
    hash.update(valid_from.to_be_bytes());
    hash.update(valid_until.to_be_bytes());
    hash.update(subject_commitment);
    hash.finalize().into()
}

fn merkle_parent(left: &[u8; 64], right: &[u8; 64]) -> [u8; 64] {
    let mut hash = Sha512::new();
    hash.update(PQC_NODE_DOMAIN);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

/// Canonical claims digest binding an `EligibilityRequirement`'s policy,
/// subject kind, and required qualifications into a `PqcCredentialCohort`.
pub fn requirement_claims_digest(requirement: &EligibilityRequirement) -> Result<Digest32, DeKyxError> {
    let mut quals: Vec<Vec<u8>> = requirement
        .required_qualifications
        .iter()
        .map(|q| serde_json::to_vec(q).map_err(|_| DeKyxError::RequirementMismatch))
        .collect::<Result<_, _>>()?;
    quals.sort();
    quals.dedup();
    let mut hash = Sha256::new();
    hash.update(b"DEKYX:PQC-CLAIMS-DIGEST:v1");
    hash.update(requirement.policy_digest);
    let kind_bytes =
        serde_json::to_vec(&requirement.subject_kind).map_err(|_| DeKyxError::RequirementMismatch)?;
    hash.update((kind_bytes.len() as u64).to_be_bytes());
    hash.update(&kind_bytes);
    hash.update((quals.len() as u64).to_be_bytes());
    for q in quals {
        hash.update((q.len() as u64).to_be_bytes());
        hash.update(&q);
    }
    Ok(hash.finalize().into())
}

impl PqcCredentialCohort {
    /// Canonical 32-byte digest of this cohort (used for status-list revocation checks).
    pub fn digest(&self) -> Result<Digest32, DeKyxError> {
        let body = self.signing_body()?;
        Ok(Sha256::digest(&body).into())
    }

    /// Issue an unlinkable Merkle cohort covering `subject_commitments` (requiring at least
    /// 2 members to prevent single-member tracking, padded to a power of two with
    /// domain-separated zero leaves) and return each member's private Merkle path.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        policy: DeploymentCryptoPolicy,
        issuer_id: Identifier,
        cohort_id: Identifier,
        claims_digest: Digest32,
        valid_from: u64,
        valid_until: u64,
        tree_depth: u8,
        subject_commitments: &[[u8; 64]],
        issuer_signer: &HybridSigner,
    ) -> Result<(Self, Vec<PqcMembershipPath>), DeKyxError> {
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeKyxError::InvalidCredential)?;
        let depth = usize::from(tree_depth);
        if issuer_id == ZERO
            || cohort_id == ZERO
            || claims_digest == ZERO
            || valid_from >= valid_until
            || depth == 0
            || depth > MAX_COHORT_DEPTH
            || subject_commitments.len() < 2
            || subject_commitments.len() > (1usize << depth)
        {
            return Err(DeKyxError::InvalidCredential);
        }
        let policy_bytes = policy.encode().map_err(|_| DeKyxError::InvalidCredential)?;
        let width = 1usize << depth;
        let pad_leaf = cohort_leaf(
            &policy_bytes,
            &issuer_id,
            &cohort_id,
            &claims_digest,
            valid_from,
            valid_until,
            &[0u8; 64],
        );
        let mut level: Vec<[u8; 64]> = subject_commitments
            .iter()
            .map(|comm| {
                cohort_leaf(
                    &policy_bytes,
                    &issuer_id,
                    &cohort_id,
                    &claims_digest,
                    valid_from,
                    valid_until,
                    comm,
                )
            })
            .collect();
        level.resize(width, pad_leaf);

        let mut layers = Vec::with_capacity(depth + 1);
        layers.push(level);
        for _ in 0..depth {
            let prev = layers.last().expect("non-empty layer");
            let mut next = Vec::with_capacity(prev.len() / 2);
            for pair in prev.chunks_exact(2) {
                next.push(merkle_parent(&pair[0], &pair[1]));
            }
            layers.push(next);
        }
        let root = layers.last().expect("root layer")[0];

        let mut paths = Vec::with_capacity(subject_commitments.len());
        for leaf_idx in 0..subject_commitments.len() {
            let mut idx = leaf_idx;
            let mut siblings = Vec::with_capacity(depth);
            let mut path_bits = Vec::with_capacity(depth);
            for layer in layers.iter().take(depth) {
                let is_right = (idx & 1) == 1;
                siblings.push(layer[idx ^ 1]);
                path_bits.push(is_right);
                idx >>= 1;
            }
            paths.push(PqcMembershipPath {
                siblings,
                path_bits,
            });
        }

        let mut cohort = Self {
            policy,
            issuer_id,
            cohort_id,
            claims_digest,
            valid_from,
            valid_until,
            tree_depth,
            credential_root: root.to_vec(),
            issuer_signature: Vec::new(),
        };
        let body = cohort.signing_body()?;
        cohort.issuer_signature = issuer_signer
            .sign(KeyPurpose::Attestation, &body)
            .map_err(|_| DeKyxError::InvalidCredentialSignature)?;
        Ok((cohort, paths))
    }

    pub fn verify(&self, issuer_public_key: &[u8], now: u64) -> Result<[u8; 64], DeKyxError> {
        self.policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeKyxError::InvalidCredential)?;
        let depth = usize::from(self.tree_depth);
        if self.issuer_id == ZERO
            || self.cohort_id == ZERO
            || self.claims_digest == ZERO
            || self.valid_from >= self.valid_until
            || now < self.valid_from
            || now > self.valid_until
            || depth == 0
            || depth > MAX_COHORT_DEPTH
        {
            return Err(DeKyxError::InvalidCredential);
        }
        let root: [u8; 64] = self
            .credential_root
            .as_slice()
            .try_into()
            .map_err(|_| DeKyxError::InvalidCredential)?;
        let body = self.signing_body()?;
        HybridVerifier
            .verify(
                KeyPurpose::Attestation,
                issuer_public_key,
                &body,
                &self.issuer_signature,
            )
            .map_err(|_| DeKyxError::InvalidCredentialSignature)?;
        Ok(root)
    }

    fn signing_body(&self) -> Result<Vec<u8>, DeKyxError> {
        let policy_bytes = self
            .policy
            .encode()
            .map_err(|_| DeKyxError::InvalidCredential)?;
        let mut out = PQC_COHORT_SIG_DOMAIN.to_vec();
        out.extend_from_slice(&(policy_bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(&policy_bytes);
        out.extend_from_slice(&self.issuer_id);
        out.extend_from_slice(&self.cohort_id);
        out.extend_from_slice(&self.claims_digest);
        out.extend_from_slice(&self.valid_from.to_be_bytes());
        out.extend_from_slice(&self.valid_until.to_be_bytes());
        out.push(self.tree_depth);
        out.extend_from_slice(&self.credential_root);
        Ok(out)
    }
}

/// Unlinkable hash-only VOLE-in-the-head presentation proving membership in an
/// issuer-signed `PqcCredentialCohort` and exact derivation of `scoped_nullifier`
/// without revealing `subject_secret`, `salt`, `subject_commitment`, or leaf position.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcPresentation {
    pub cohort: PqcCredentialCohort,
    pub scope: Vec<u8>,
    pub request_context: Digest32,
    pub scoped_nullifier: Vec<u8>,
    pub proof: Vec<u8>,
}

struct OwnedUnlinkableWitness {
    subject_secret: [u8; SECRET_BYTES],
    salt: [u8; SALT_BYTES],
    siblings: Vec<[u8; 64]>,
    path_bits: Vec<bool>,
}

impl Drop for OwnedUnlinkableWitness {
    fn drop(&mut self) {
        self.subject_secret.fill(0);
        self.salt.fill(0);
    }
}

struct DeKyxUnlinkableRelation {
    policy_bytes: Vec<u8>,
    issuer_id: Identifier,
    cohort_id: Identifier,
    claims_digest: Digest32,
    valid_from: u64,
    valid_until: u64,
    tree_depth: usize,
    credential_root: [u8; 64],
    scope: Vec<u8>,
    request_context: Digest32,
    scoped_nullifier: [u8; 64],
}

fn select_bytes<C: Core>(
    circuit: &mut Circuit<C>,
    cond: Bit<C::Wire>,
    if_false: &[Byte<C::Wire>],
    if_true: &[Byte<C::Wire>],
) -> Vec<Byte<C::Wire>> {
    debug_assert_eq!(if_false.len(), if_true.len());
    if_false
        .iter()
        .zip(if_true)
        .map(|(a, b)| {
            let mut out = [Bit::Const(false); 8];
            for i in 0..8 {
                let diff = circuit.xor(a[i], b[i]);
                let masked = circuit.and(cond, diff);
                out[i] = circuit.xor(a[i], masked);
            }
            out
        })
        .collect()
}

impl Relation for DeKyxUnlinkableRelation {
    type Witness = OwnedUnlinkableWitness;

    fn statement(&self) -> Vec<u8> {
        let mut out = PQC_RELATION_DOMAIN.to_vec();
        out.extend_from_slice(&(self.policy_bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.policy_bytes);
        out.extend_from_slice(&self.issuer_id);
        out.extend_from_slice(&self.cohort_id);
        out.extend_from_slice(&self.claims_digest);
        out.extend_from_slice(&self.valid_from.to_be_bytes());
        out.extend_from_slice(&self.valid_until.to_be_bytes());
        out.push(self.tree_depth as u8);
        out.extend_from_slice(&self.credential_root);
        out.extend_from_slice(&(self.scope.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.request_context);
        out.extend_from_slice(&self.scoped_nullifier);
        out
    }

    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&Self::Witness>) {
        let secret = bytes::secret(
            circuit,
            SECRET_BYTES,
            witness.map(|w| w.subject_secret.as_slice()),
        );
        let salt = bytes::secret(circuit, SALT_BYTES, witness.map(|w| w.salt.as_slice()));

        // 1. Private subject commitment (never revealed to verifier).
        let mut subj_preimage =
            Vec::with_capacity(PQC_SUBJECT_DOMAIN.len() + 8 + self.policy_bytes.len() + 128);
        subj_preimage.extend(bytes::constant(PQC_SUBJECT_DOMAIN));
        subj_preimage.extend(bytes::constant(
            &(self.policy_bytes.len() as u64).to_be_bytes(),
        ));
        subj_preimage.extend(bytes::constant(&self.policy_bytes));
        subj_preimage.extend_from_slice(&secret);
        subj_preimage.extend_from_slice(&salt);
        let subject_comm = sha512(circuit, &subj_preimage);

        // 2. Private Merkle leaf.
        let mut leaf_preimage = Vec::with_capacity(
            PQC_LEAF_DOMAIN.len() + 8 + self.policy_bytes.len() + 32 * 3 + 16 + 64,
        );
        leaf_preimage.extend(bytes::constant(PQC_LEAF_DOMAIN));
        leaf_preimage.extend(bytes::constant(
            &(self.policy_bytes.len() as u64).to_be_bytes(),
        ));
        leaf_preimage.extend(bytes::constant(&self.policy_bytes));
        leaf_preimage.extend(bytes::constant(&self.issuer_id));
        leaf_preimage.extend(bytes::constant(&self.cohort_id));
        leaf_preimage.extend(bytes::constant(&self.claims_digest));
        leaf_preimage.extend(bytes::constant(&self.valid_from.to_be_bytes()));
        leaf_preimage.extend(bytes::constant(&self.valid_until.to_be_bytes()));
        leaf_preimage.extend_from_slice(&subject_comm);
        let mut current = sha512(circuit, &leaf_preimage);

        // 3. Private Merkle authentication path up to the issuer-signed cohort root.
        for level in 0..self.tree_depth {
            let sibling = bytes::secret(
                circuit,
                64,
                witness.and_then(|w| w.siblings.get(level).map(|s| s.as_slice())),
            );
            let is_right =
                circuit.secret(witness.and_then(|w| w.path_bits.get(level).copied()));
            let left = select_bytes(circuit, is_right, &current, &sibling);
            let right = select_bytes(circuit, is_right, &sibling, &current);
            let mut node_preimage = Vec::with_capacity(PQC_NODE_DOMAIN.len() + 128);
            node_preimage.extend(bytes::constant(PQC_NODE_DOMAIN));
            node_preimage.extend_from_slice(&left);
            node_preimage.extend_from_slice(&right);
            current = sha512(circuit, &node_preimage);
        }
        bytes::assert_equal(
            circuit,
            &current,
            &bytes::constant(&self.credential_root),
        );

        // 4. Deterministic scope-bound nullifier.
        let mut null_preimage = Vec::with_capacity(
            PQC_NULLIFIER_DOMAIN.len() + 16 + self.policy_bytes.len() + self.scope.len() + 64,
        );
        null_preimage.extend(bytes::constant(PQC_NULLIFIER_DOMAIN));
        null_preimage.extend(bytes::constant(
            &(self.policy_bytes.len() as u64).to_be_bytes(),
        ));
        null_preimage.extend(bytes::constant(&self.policy_bytes));
        null_preimage.extend(bytes::constant(&(self.scope.len() as u64).to_be_bytes()));
        null_preimage.extend(bytes::constant(&self.scope));
        null_preimage.extend_from_slice(&secret);
        let null_digest = sha512(circuit, &null_preimage);
        bytes::assert_equal(
            circuit,
            &null_digest,
            &bytes::constant(&self.scoped_nullifier),
        );
    }
}

impl PqcPresentation {
    pub fn prove(
        cohort: PqcCredentialCohort,
        witness: &PqcSubjectWitness,
        path: &PqcMembershipPath,
        scope: Vec<u8>,
        request_context: Digest32,
    ) -> Result<Self, DeKyxError> {
        let depth = usize::from(cohort.tree_depth);
        if scope.is_empty()
            || scope.len() > 256
            || request_context == ZERO
            || depth == 0
            || depth > MAX_COHORT_DEPTH
            || path.siblings.len() != depth
            || path.path_bits.len() != depth
        {
            return Err(DeKyxError::InvalidAnonymousProof);
        }
        cohort
            .policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        let policy_bytes = cohort
            .policy
            .encode()
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        let credential_root: [u8; 64] = cohort
            .credential_root
            .as_slice()
            .try_into()
            .map_err(|_| DeKyxError::InvalidCredential)?;
        let scoped_nullifier = witness.scoped_nullifier(&cohort.policy, &scope)?;
        let relation = DeKyxUnlinkableRelation {
            policy_bytes,
            issuer_id: cohort.issuer_id,
            cohort_id: cohort.cohort_id,
            claims_digest: cohort.claims_digest,
            valid_from: cohort.valid_from,
            valid_until: cohort.valid_until,
            tree_depth: depth,
            credential_root,
            scope: scope.clone(),
            request_context,
            scoped_nullifier,
        };
        let owned = OwnedUnlinkableWitness {
            subject_secret: witness.subject_secret,
            salt: witness.salt,
            siblings: path.siblings.clone(),
            path_bits: path.path_bits.clone(),
        };
        let proof = voleith::prove(DEFAULT_PQC_PROOF_LEVEL, &relation, &owned)
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        Ok(Self {
            cohort,
            scope,
            request_context,
            scoped_nullifier: scoped_nullifier.to_vec(),
            proof,
        })
    }

    pub fn verify(
        &self,
        expected_policy: &DeploymentCryptoPolicy,
        issuer_public_key: &[u8],
        expected_scope: &[u8],
        expected_request_context: Digest32,
        now: u64,
    ) -> Result<[u8; 64], DeKyxError> {
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        expected_policy
            .require_same(&self.cohort.policy)
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        if self.scope != expected_scope
            || self.scope.is_empty()
            || self.scope.len() > 256
            || self.request_context != expected_request_context
            || expected_request_context == ZERO
        {
            return Err(DeKyxError::InvalidAnonymousProof);
        }
        let credential_root = self.cohort.verify(issuer_public_key, now)?;
        let scoped_nullifier: [u8; 64] = self
            .scoped_nullifier
            .as_slice()
            .try_into()
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        let policy_bytes = expected_policy
            .encode()
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        let relation = DeKyxUnlinkableRelation {
            policy_bytes,
            issuer_id: self.cohort.issuer_id,
            cohort_id: self.cohort.cohort_id,
            claims_digest: self.cohort.claims_digest,
            valid_from: self.cohort.valid_from,
            valid_until: self.cohort.valid_until,
            tree_depth: usize::from(self.cohort.tree_depth),
            credential_root,
            scope: self.scope.clone(),
            request_context: self.request_context,
            scoped_nullifier,
        };
        voleith::verify(DEFAULT_PQC_PROOF_LEVEL, &relation, &self.proof)
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        Ok(scoped_nullifier)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkfmi_crypto::{mode::PqcMode, suite::Version};

    #[test]
    fn pqc_dekyx_unlinkable_cohort_presentation_verifies_across_scopes() {
        let mut rng = rand_core::OsRng;
        let policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "dekyx-pqc-unlinkable-test".to_owned(),
            mode: PqcMode::On,
        };
        let issuer = HybridSigner::generate().unwrap();
        let alice = PqcSubjectWitness::generate(&mut rng);
        let bob = PqcSubjectWitness::generate(&mut rng);
        let (cohort, paths) = PqcCredentialCohort::issue(
            policy.clone(),
            [0x11; 32],
            [0x12; 32],
            [0x22; 32],
            100,
            2_000,
            4,
            &[
                alice.subject_commitment(&policy).unwrap(),
                bob.subject_commitment(&policy).unwrap(),
            ],
            &issuer,
        )
        .unwrap();

        let scope_a = b"oclob:market:us-treasury-10y".to_vec();
        let scope_b = b"aethel:facility:trade-finance".to_vec();
        let ctx_a = [0x33; 32];
        let ctx_b = [0x34; 32];

        let pres_a =
            PqcPresentation::prove(cohort.clone(), &alice, &paths[0], scope_a.clone(), ctx_a)
                .unwrap();
        let pres_b =
            PqcPresentation::prove(cohort.clone(), &alice, &paths[0], scope_b.clone(), ctx_b)
                .unwrap();

        let null_a = pres_a
            .verify(&policy, &issuer.public_key(), &scope_a, ctx_a, 500)
            .unwrap();
        let null_b = pres_b
            .verify(&policy, &issuer.public_key(), &scope_b, ctx_b, 500)
            .unwrap();

        // Different scopes produce distinct nullifiers and identical cohort header (no subject link).
        assert_ne!(null_a, null_b);
        assert_eq!(pres_a.cohort, pres_b.cohort);

        // Cross-scope and cross-context replays fail.
        assert!(pres_a
            .verify(&policy, &issuer.public_key(), &scope_b, ctx_a, 500)
            .is_err());
        assert!(pres_a
            .verify(&policy, &issuer.public_key(), &scope_a, ctx_b, 500)
            .is_err());

        // Non-member witness cannot produce a valid membership proof using Alice's path.
        let mallory = PqcSubjectWitness::generate(&mut rng);
        assert!(
            PqcPresentation::prove(cohort, &mallory, &paths[0], scope_a.clone(), ctx_a).is_err()
        );

        // Tampered proof bytes fail verification.
        let mut tampered = pres_a;
        tampered.proof[0] ^= 0x01;
        assert!(tampered
            .verify(&policy, &issuer.public_key(), &scope_a, ctx_a, 500)
            .is_err());
    }
}

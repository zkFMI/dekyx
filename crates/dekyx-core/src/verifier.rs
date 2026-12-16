use super::*;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EligibilityRequirement {
    pub issuer_id: Identifier,
    pub issuer_key_epoch: u64,
    pub issuer_namespace_digest: Digest32,
    pub subject_kind: SubjectKind,
    pub scope_digest: Digest32,
    pub policy_digest: Digest32,
    pub required_qualifications: Vec<Qualification>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedEligibility {
    pub issuer_id: Identifier,
    pub issuer_key_epoch: u64,
    pub issuer_namespace_digest: Digest32,
    pub subject_kind: SubjectKind,
    pub subject_commitment: [u8; 32],
    pub subject_nullifier: [u8; 32],
    pub subject_line_id: Digest32,
    pub policy_digest: Digest32,
    pub proof_digest: Digest32,
    pub valid_until: u64,
}

pub trait EligibilityProvider {
    type Evidence;

    fn verify_eligibility(
        &self,
        requirement: &EligibilityRequirement,
        context: &PresentationContext,
        evidence: &Self::Evidence,
        now: u64,
    ) -> Result<VerifiedEligibility, DeKyxError>;
}

pub struct DeKyxVerifier<'a> {
    pub issuers: &'a IssuerRegistry,
    pub status_list: &'a RevocationStatusList,
}

impl DeKyxVerifier<'_> {
    /// Policy-enforcing eligibility verification: under `PqcMode::On`, classical
    /// Ristretto `AnonymousPresentation` is refused fail-closed.
    pub fn verify_eligibility_for_policy(
        &self,
        policy: Option<&zkfmi_crypto::mode::DeploymentCryptoPolicy>,
        requirement: &EligibilityRequirement,
        context: &PresentationContext,
        evidence: &AnonymousPresentation,
        now: u64,
    ) -> Result<VerifiedEligibility, DeKyxError> {
        if let Some(active) = policy {
            active
                .require_proof_security(zkfmi_crypto::mode::ProofSecurity::Classical)
                .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        }
        self.verify_eligibility(requirement, context, evidence, now)
    }

    /// Verify a post-quantum unlinkable `PqcPresentation` against the registered
    /// active issuer in `self.issuers` (binding the issuer's registered Ed25519+ML-DSA-65
    /// key, status-list revocation check, and `requirement_claims_digest`).
    pub fn verify_pqc_presentation(
        &self,
        expected_policy: &zkfmi_crypto::mode::DeploymentCryptoPolicy,
        requirement: &EligibilityRequirement,
        presentation: &pqc::PqcPresentation,
        expected_scope: &[u8],
        expected_request_context: Digest32,
        now: u64,
    ) -> Result<[u8; 64], DeKyxError> {
        if presentation.cohort.issuer_id != requirement.issuer_id
            || requirement.issuer_id == ZERO
            || requirement.issuer_key_epoch == 0
            || requirement.issuer_namespace_digest == ZERO
            || presentation.cohort.claims_digest != pqc::requirement_claims_digest(requirement)?
        {
            return Err(DeKyxError::RequirementMismatch);
        }
        let issuer = self
            .issuers
            .issuer(&requirement.issuer_id, requirement.issuer_key_epoch)?;
        if !issuer.active_for(requirement.subject_kind, now)
            || issuer.namespace_digest != requirement.issuer_namespace_digest
        {
            return Err(DeKyxError::IssuerNotAuthorized);
        }
        self.status_list.verify(issuer, now)?;
        let cohort_digest = presentation.cohort.digest()?;
        if self
            .status_list
            .revoked_credentials
            .binary_search(&cohort_digest)
            .is_ok()
        {
            return Err(DeKyxError::RevokedCredential);
        }
        let mut registered_hybrid_pk = Vec::with_capacity(32 + issuer.pq_public_key.len());
        registered_hybrid_pk.extend_from_slice(&issuer.public_key);
        registered_hybrid_pk.extend_from_slice(&issuer.pq_public_key);
        presentation.verify(
            expected_policy,
            &registered_hybrid_pk,
            expected_scope,
            expected_request_context,
            now,
        )
    }
}

/// Post-quantum `EligibilityProvider` backed by unlinkable Merkle cohort
/// `PqcPresentation` proofs and registered Ed25519 + ML-DSA-65 issuers.
pub struct PqcDeKyxVerifier<'a> {
    pub policy: &'a zkfmi_crypto::mode::DeploymentCryptoPolicy,
    pub issuers: &'a IssuerRegistry,
    pub status_list: &'a RevocationStatusList,
}

impl EligibilityProvider for PqcDeKyxVerifier<'_> {
    type Evidence = pqc::PqcPresentation;

    fn verify_eligibility(
        &self,
        requirement: &EligibilityRequirement,
        context: &PresentationContext,
        evidence: &Self::Evidence,
        now: u64,
    ) -> Result<VerifiedEligibility, DeKyxError> {
        if context.valid_until < now || context.scope_digest != requirement.scope_digest {
            return Err(DeKyxError::RequirementMismatch);
        }
        let verifier = DeKyxVerifier {
            issuers: self.issuers,
            status_list: self.status_list,
        };
        let scoped_nullifier = verifier.verify_pqc_presentation(
            self.policy,
            requirement,
            evidence,
            &context.scope_digest,
            context.request_digest,
            now,
        )?;
        let issuer = self
            .issuers
            .issuer(&requirement.issuer_id, requirement.issuer_key_epoch)?;
        let nullifier_32: [u8; 32] = Sha256::new()
            .chain_update(b"DEKYX:PQC-VERIFIED-NULLIFIER:v1")
            .chain_update(scoped_nullifier)
            .finalize()
            .into();
        let line_id: [u8; 32] = Sha256::new()
            .chain_update(b"DEKYX:PQC-SUBJECT-LINE:v1")
            .chain_update(requirement.issuer_id)
            .chain_update(context.scope_digest)
            .chain_update(scoped_nullifier)
            .finalize()
            .into();
        let proof_digest: [u8; 32] = Sha256::new()
            .chain_update(b"DEKYX:PQC-PRESENTATION-DIGEST:v1")
            .chain_update(&evidence.proof)
            .finalize()
            .into();
        Ok(VerifiedEligibility {
            issuer_id: requirement.issuer_id,
            issuer_key_epoch: requirement.issuer_key_epoch,
            issuer_namespace_digest: issuer.namespace_digest,
            subject_kind: requirement.subject_kind,
            // Zeroed deliberately: unlinkable Merkle cohort presentation reveals no static subject ID.
            subject_commitment: [0u8; 32],
            subject_nullifier: nullifier_32,
            subject_line_id: line_id,
            policy_digest: requirement.policy_digest,
            proof_digest,
            valid_until: evidence.cohort.valid_until.min(context.valid_until),
        })
    }
}

impl EligibilityProvider for DeKyxVerifier<'_> {
    type Evidence = AnonymousPresentation;

    fn verify_eligibility(
        &self,
        requirement: &EligibilityRequirement,
        context: &PresentationContext,
        evidence: &Self::Evidence,
        now: u64,
    ) -> Result<VerifiedEligibility, DeKyxError> {
        if &evidence.context != context
            || context.valid_until < now
            || evidence.credential.issuer_id != requirement.issuer_id
            || evidence.credential.issuer_key_epoch != requirement.issuer_key_epoch
            || requirement.issuer_id == ZERO
            || requirement.issuer_key_epoch == 0
            || requirement.issuer_namespace_digest == ZERO
            || evidence.credential.subject_kind != requirement.subject_kind
            || evidence.credential.scope_digest != requirement.scope_digest
            || context.scope_digest != requirement.scope_digest
            || evidence.credential.policy_digest != requirement.policy_digest
            || evidence.credential.valid_from > now
            || evidence.credential.valid_until < now
            || requirement.required_qualifications.len() > 256
            || evidence.qualifications.len() > 256
        {
            return Err(DeKyxError::RequirementMismatch);
        }
        let issuer = self.issuers.issuer(
            &evidence.credential.issuer_id,
            evidence.credential.issuer_key_epoch,
        )?;
        if !issuer.active_for(requirement.subject_kind, now) {
            return Err(DeKyxError::IssuerNotAuthorized);
        }
        if issuer.namespace_digest != requirement.issuer_namespace_digest {
            return Err(DeKyxError::IssuerNotAuthorized);
        }
        evidence.credential.verify_signature(issuer)?;
        self.status_list.verify(issuer, now)?;
        if self.status_list.status_epoch < evidence.credential.status_epoch {
            return Err(DeKyxError::StaleStatusList);
        }
        let credential_digest = evidence.credential.digest()?;
        if self
            .status_list
            .revoked_credentials
            .binary_search(&credential_digest)
            .is_ok()
        {
            return Err(DeKyxError::RevokedCredential);
        }
        let required: BTreeSet<_> = requirement
            .required_qualifications
            .iter()
            .cloned()
            .collect();
        let supplied: BTreeSet<_> = evidence
            .qualifications
            .iter()
            .map(|proof| proof.qualification.clone())
            .collect();
        if required != supplied || supplied.len() != evidence.qualifications.len() {
            return Err(DeKyxError::RequirementMismatch);
        }
        for proof in &evidence.qualifications {
            proof.verify(&evidence.credential.qualifications_root)?;
        }
        evidence.verify_proof()?;
        Ok(VerifiedEligibility {
            issuer_id: evidence.credential.issuer_id,
            issuer_key_epoch: evidence.credential.issuer_key_epoch,
            issuer_namespace_digest: issuer.namespace_digest,
            subject_kind: evidence.credential.subject_kind,
            subject_commitment: evidence.credential.subject_commitment,
            subject_nullifier: evidence.nullifier,
            subject_line_id: evidence.subject_line_id()?,
            policy_digest: evidence.credential.policy_digest,
            proof_digest: evidence.digest()?,
            valid_until: evidence.credential.valid_until.min(context.valid_until),
        })
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentationLedger {
    consumed_contexts: BTreeSet<Digest32>,
}

impl PresentationLedger {
    pub fn is_empty(&self) -> bool {
        self.consumed_contexts.is_empty()
    }

    pub fn len(&self) -> usize {
        self.consumed_contexts.len()
    }

    /// Consumes one (scope pseudonym, context) pair. A re-randomized proof of
    /// the same credential for the same context is therefore a replay.
    pub fn consume(
        &mut self,
        subject_nullifier: &[u8; 32],
        context: &PresentationContext,
    ) -> Result<Digest32, DeKyxError> {
        let mut hash = Sha256::new();
        hash.update(b"DEKYX:CONTEXT-USE:v1");
        hash.update(subject_nullifier);
        hash.update(context.digest()?);
        let id: Digest32 = hash.finalize().into();
        if !self.consumed_contexts.insert(id) {
            return Err(DeKyxError::ReplayedContext);
        }
        Ok(id)
    }
}

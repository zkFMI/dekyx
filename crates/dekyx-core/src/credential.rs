use super::*;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Qualification {
    /// Human-readable namespace such as `jp.kyb` or `market.qomm`.
    pub namespace: String,
    /// Digest of the exact predicate, schema, and accepted value.
    pub predicate_digest: Digest32,
}

impl Qualification {
    pub fn validate(&self) -> Result<(), DeKyxError> {
        if self.namespace.is_empty()
            || self.namespace.len() > 128
            || self.namespace.chars().any(char::is_control)
            || self.predicate_digest == ZERO
        {
            return Err(DeKyxError::InvalidQualification);
        }
        Ok(())
    }

    pub fn leaf_digest(&self) -> Result<Digest32, DeKyxError> {
        self.validate()?;
        let mut hash = Sha256::new();
        hash.update(QUALIFICATION_LEAF_DOMAIN);
        hash.update((self.namespace.len() as u32).to_be_bytes());
        hash.update(self.namespace.as_bytes());
        hash.update(self.predicate_digest);
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct QualificationProof {
    pub qualification: Qualification,
    pub index: u32,
    pub total: u32,
    pub siblings: Vec<Digest32>,
}

impl QualificationProof {
    pub fn verify(&self, expected_root: &Digest32) -> Result<(), DeKyxError> {
        if self.total == 0 || self.index >= self.total || self.siblings.len() > 32 {
            return Err(DeKyxError::InvalidQualificationProof);
        }
        let mut node = self.qualification.leaf_digest()?;
        let mut position = self.index as usize;
        let mut width = self.total as usize;
        for sibling in &self.siblings {
            if position == width - 1 && width % 2 == 1 && sibling != &node {
                return Err(DeKyxError::InvalidQualificationProof);
            }
            node = if position % 2 == 0 {
                qualification_node(&node, sibling)
            } else {
                qualification_node(sibling, &node)
            };
            position /= 2;
            width = width.div_ceil(2);
        }
        if width != 1 || node != *expected_root {
            return Err(DeKyxError::InvalidQualificationProof);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignatureBytes {
    pub first: [u8; 32],
    pub second: [u8; 32],
    pub pq: Vec<u8>,
}

impl SignatureBytes {
    pub(crate) fn from_signature(signature: HybridSignature) -> Self {
        Self {
            first: signature.classical[..32]
                .try_into()
                .expect("fixed signature half"),
            second: signature.classical[32..]
                .try_into()
                .expect("fixed signature half"),
            pq: signature.pq,
        }
    }

    pub(crate) fn signature(&self) -> HybridSignature {
        HybridSignature {
            classical: [self.first.as_slice(), self.second.as_slice()].concat(),
            pq: self.pq.clone(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Credential {
    pub credential_id: Identifier,
    pub issuer_id: Identifier,
    pub issuer_key_epoch: u64,
    pub subject_kind: SubjectKind,
    pub subject_commitment: [u8; 32],
    pub holder_public_key: Vec<u8>,
    pub holder_suite: Suite,
    pub scope_digest: Digest32,
    pub policy_digest: Digest32,
    pub qualifications_root: Digest32,
    pub status_epoch: u64,
    pub valid_from: u64,
    pub valid_until: u64,
    pub signature: SignatureBytes,
}

impl Credential {
    pub fn statement_digest(&self) -> Result<Digest32, DeKyxError> {
        if [
            self.credential_id,
            self.issuer_id,
            self.subject_commitment,
            self.scope_digest,
            self.policy_digest,
            self.qualifications_root,
        ]
        .contains(&ZERO)
            || self.issuer_key_epoch == 0
            || self.status_epoch == 0
            || self.valid_from == 0
            || self.valid_from > self.valid_until
        {
            return Err(DeKyxError::InvalidCredential);
        }
        decompress_non_identity(self.subject_commitment)?;
        if self.holder_suite != Suite::new(SuiteId::MlDsa65)
            || self.holder_public_key.len() != ML_DSA_65_PK_BYTES
        {
            return Err(DeKyxError::InvalidCredential);
        }
        let mut hash = Sha256::new();
        hash.update(CREDENTIAL_DOMAIN);
        hash.update(self.credential_id);
        hash.update(self.issuer_id);
        hash.update(self.issuer_key_epoch.to_be_bytes());
        hash.update([self.subject_kind.tag()]);
        hash.update(self.subject_commitment);
        hash.update(self.holder_suite.encode());
        hash.update(&self.holder_public_key);
        hash.update(self.scope_digest);
        hash.update(self.policy_digest);
        hash.update(self.qualifications_root);
        hash.update(self.status_epoch.to_be_bytes());
        hash.update(self.valid_from.to_be_bytes());
        hash.update(self.valid_until.to_be_bytes());
        Ok(hash.finalize().into())
    }

    pub fn digest(&self) -> Result<Digest32, DeKyxError> {
        let mut hash = Sha256::new();
        hash.update(self.statement_digest()?);
        hash.update(
            self.signature
                .signature()
                .encode()
                .map_err(|_| DeKyxError::InvalidCredentialSignature)?,
        );
        Ok(hash.finalize().into())
    }

    pub(crate) fn verify_signature(&self, issuer: &IssuerDefinition) -> Result<(), DeKyxError> {
        issuer.validate()?;
        HybridVerifier
            .verify_hybrid(
                KeyPurpose::Attestation,
                &issuer.hybrid_public_key(),
                &self.statement_digest()?,
                &self.signature.signature(),
            )
            .map_err(|_| DeKyxError::InvalidCredentialSignature)
    }
}

pub struct CredentialWitness {
    pub(crate) subject_secret: Scalar,
    pub(crate) blinding: Scalar,
    pub(crate) qualifications: Vec<Qualification>,
    pub(crate) holder_key: MlDsa65Signer,
}

pub(crate) fn fresh_holder_key<R: RngCore + CryptoRng>(rng: &mut R) -> MlDsa65Signer {
    let mut seed = SecretBytes::new(vec![0; 32]);
    rng.fill_bytes(&mut seed);
    MlDsa65Signer::from_seed(
        seed.as_slice()
            .try_into()
            .expect("fixed holder seed length"),
    )
}

impl CredentialWitness {
    pub fn random<R: RngCore + CryptoRng>(
        qualifications: Vec<Qualification>,
        rng: &mut R,
    ) -> Result<Self, DeKyxError> {
        let mut secret = Scalar::random(&mut *rng);
        while secret == Scalar::ZERO {
            secret = Scalar::random(&mut *rng);
        }
        Self::from_scalars_with_holder(
            secret,
            Scalar::random(&mut *rng),
            qualifications,
            fresh_holder_key(rng),
        )
    }

    /// Create a new witness with an independent fresh PQ holder key.
    /// Restoring an issued credential requires its original holder key through
    /// `from_scalars_with_holder`; the curve scalars cannot reconstruct it.
    pub fn from_scalars(
        subject_secret: Scalar,
        blinding: Scalar,
        qualifications: Vec<Qualification>,
    ) -> Result<Self, DeKyxError> {
        let holder_key = MlDsa65Signer::generate().map_err(|_| DeKyxError::InvalidWitness)?;
        Self::from_scalars_with_holder(subject_secret, blinding, qualifications, holder_key)
    }

    pub fn from_scalars_with_holder(
        subject_secret: Scalar,
        blinding: Scalar,
        qualifications: Vec<Qualification>,
        holder_key: MlDsa65Signer,
    ) -> Result<Self, DeKyxError> {
        if subject_secret == Scalar::ZERO {
            return Err(DeKyxError::InvalidWitness);
        }
        let qualifications = canonical_qualifications(&qualifications)?;
        Ok(Self {
            subject_secret,
            blinding,
            qualifications,
            holder_key,
        })
    }

    /// Keeps the subject secret and qualifications while drawing a fresh
    /// blinding and independent PQ key for a new credential. No holder public
    /// key is reused to link credentials across scopes.
    pub fn rerandomize<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Self {
        Self {
            subject_secret: self.subject_secret,
            blinding: Scalar::random(&mut *rng),
            qualifications: self.qualifications.clone(),
            holder_key: fresh_holder_key(rng),
        }
    }

    pub fn holder_public_key(&self) -> Vec<u8> {
        self.holder_key.public_key()
    }

    pub fn holder_suite(&self) -> Suite {
        self.holder_key.suite()
    }

    pub fn subject_commitment(&self) -> [u8; 32] {
        (RISTRETTO_BASEPOINT_POINT * self.subject_secret + blinding_generator() * self.blinding)
            .compress()
            .to_bytes()
    }

    pub fn scope_nullifier(&self, scope: &Digest32) -> [u8; 32] {
        (nullifier_generator(scope) * self.subject_secret)
            .compress()
            .to_bytes()
    }

    pub fn qualification_proof(
        &self,
        qualification: &Qualification,
    ) -> Result<QualificationProof, DeKyxError> {
        qualification_proof(&self.qualifications, qualification)
    }

    /// Proves possession of the secret opening used in an issuance request.
    /// The issuer sees only the commitment and proof, never either scalar.
    pub fn prove_issuance<R: RngCore + CryptoRng>(
        &self,
        request: &CredentialRequest,
        rng: &mut R,
    ) -> Result<CredentialIssuanceProof, DeKyxError> {
        if request.subject_commitment != self.subject_commitment()
            || request.holder_public_key != self.holder_public_key()
            || request.holder_suite != self.holder_suite()
            || canonical_qualifications(&request.qualifications)? != self.qualifications
        {
            return Err(DeKyxError::MismatchedWitnessOrContext);
        }
        request.statement_digest()?;
        let nonce_subject = Scalar::random(&mut *rng);
        let nonce_blinding = Scalar::random(&mut *rng);
        let announcement_commitment = (RISTRETTO_BASEPOINT_POINT * nonce_subject
            + blinding_generator() * nonce_blinding)
            .compress()
            .to_bytes();
        let challenge = issuance_challenge(request, &announcement_commitment)?;
        let mut proof = CredentialIssuanceProof {
            announcement_commitment,
            response_subject: (nonce_subject + challenge * self.subject_secret).to_bytes(),
            response_blinding: (nonce_blinding + challenge * self.blinding).to_bytes(),
            holder_signature: Vec::new(),
        };
        proof.holder_signature = self
            .holder_key
            .sign(
                KeyPurpose::Attestation,
                &proof.holder_signing_message(request)?,
            )
            .map_err(|_| DeKyxError::InvalidIssuanceProof)?;
        Ok(proof)
    }
}

pub struct CredentialIssuer {
    definition: IssuerDefinition,
    signing_key: HybridSigner,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialRequest {
    pub credential_id: Identifier,
    pub issuer_id: Identifier,
    pub issuer_key_epoch: u64,
    pub subject_kind: SubjectKind,
    pub subject_commitment: [u8; 32],
    pub holder_public_key: Vec<u8>,
    pub holder_suite: Suite,
    pub scope_digest: Digest32,
    pub policy_digest: Digest32,
    pub qualifications: Vec<Qualification>,
    pub status_epoch: u64,
    pub valid_from: u64,
    pub valid_until: u64,
}

impl CredentialRequest {
    pub fn statement_digest(&self) -> Result<Digest32, DeKyxError> {
        if [
            self.credential_id,
            self.issuer_id,
            self.subject_commitment,
            self.scope_digest,
            self.policy_digest,
        ]
        .contains(&ZERO)
            || self.issuer_key_epoch == 0
            || self.status_epoch == 0
            || self.valid_from == 0
            || self.valid_from > self.valid_until
        {
            return Err(DeKyxError::InvalidCredential);
        }
        decompress_non_identity(self.subject_commitment)?;
        if self.holder_suite != Suite::new(SuiteId::MlDsa65)
            || self.holder_public_key.len() != ML_DSA_65_PK_BYTES
        {
            return Err(DeKyxError::InvalidCredential);
        }
        let qualifications_root = qualification_root(&self.qualifications)?;
        Ok(digest_fields(
            ISSUANCE_REQUEST_DOMAIN,
            &[
                &self.credential_id,
                &self.issuer_id,
                &self.issuer_key_epoch.to_be_bytes(),
                &[self.subject_kind.tag()],
                &self.subject_commitment,
                &self.holder_suite.encode(),
                &self.holder_public_key,
                &self.scope_digest,
                &self.policy_digest,
                &qualifications_root,
                &self.status_epoch.to_be_bytes(),
                &self.valid_from.to_be_bytes(),
                &self.valid_until.to_be_bytes(),
            ],
        ))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialIssuanceProof {
    pub announcement_commitment: [u8; 32],
    pub response_subject: [u8; 32],
    pub response_blinding: [u8; 32],
    pub holder_signature: Vec<u8>,
}

impl CredentialIssuanceProof {
    pub fn holder_signing_message(
        &self,
        request: &CredentialRequest,
    ) -> Result<Digest32, DeKyxError> {
        Ok(digest_fields(
            b"DEKYX:HOLDER-ISSUANCE:v2",
            &[
                &request.statement_digest()?,
                &self.announcement_commitment,
                &self.response_subject,
                &self.response_blinding,
            ],
        ))
    }

    pub(crate) fn verify(&self, request: &CredentialRequest) -> Result<(), DeKyxError> {
        MlDsa65Verifier
            .verify(
                KeyPurpose::Attestation,
                &request.holder_public_key,
                &self.holder_signing_message(request)?,
                &self.holder_signature,
            )
            .map_err(|_| DeKyxError::InvalidIssuanceProof)?;
        let commitment = decompress_non_identity(request.subject_commitment)?;
        let announcement = decompress_point(self.announcement_commitment)?;
        let response_subject = canonical_scalar(self.response_subject)?;
        let response_blinding = canonical_scalar(self.response_blinding)?;
        let challenge = issuance_challenge(request, &self.announcement_commitment)?;
        if RISTRETTO_BASEPOINT_POINT * response_subject + blinding_generator() * response_blinding
            != announcement + commitment * challenge
        {
            return Err(DeKyxError::InvalidIssuanceProof);
        }
        Ok(())
    }
}

impl CredentialIssuer {
    pub fn new(
        definition: IssuerDefinition,
        signing_key: SigningKey,
        pq_signing_key: MlDsa65Signer,
    ) -> Result<Self, DeKyxError> {
        definition.validate()?;
        let signing_key = HybridSigner::new(Ed25519Signer::from_key(signing_key), pq_signing_key);
        if definition.hybrid_public_key() != signing_key.public_key() {
            return Err(DeKyxError::InvalidIssuerKey);
        }
        Ok(Self {
            definition,
            signing_key,
        })
    }

    pub fn issue(
        &self,
        request: CredentialRequest,
        holder_proof: CredentialIssuanceProof,
    ) -> Result<Credential, DeKyxError> {
        if request.issuer_id != self.definition.issuer_id
            || request.issuer_key_epoch != self.definition.key_epoch
            || !self
                .definition
                .supported_subjects
                .contains(&request.subject_kind)
            || request.valid_from < self.definition.valid_from
            || request.valid_until > self.definition.valid_until
        {
            return Err(DeKyxError::IssuerNotAuthorized);
        }
        request.statement_digest()?;
        holder_proof.verify(&request)?;
        let mut credential = Credential {
            credential_id: request.credential_id,
            issuer_id: self.definition.issuer_id,
            issuer_key_epoch: self.definition.key_epoch,
            subject_kind: request.subject_kind,
            subject_commitment: request.subject_commitment,
            holder_public_key: request.holder_public_key,
            holder_suite: request.holder_suite,
            scope_digest: request.scope_digest,
            policy_digest: request.policy_digest,
            qualifications_root: qualification_root(&request.qualifications)?,
            status_epoch: request.status_epoch,
            valid_from: request.valid_from,
            valid_until: request.valid_until,
            signature: SignatureBytes {
                first: ZERO,
                second: ZERO,
                pq: Vec::new(),
            },
        };
        credential.signature = SignatureBytes::from_signature(
            self.signing_key
                .sign_hybrid(KeyPurpose::Attestation, &credential.statement_digest()?)
                .map_err(|_| DeKyxError::InvalidCredentialSignature)?,
        );
        Ok(credential)
    }

    pub fn issue_status_list(
        &self,
        status_epoch: u64,
        effective_at: u64,
        valid_until: u64,
        revoked_credentials: Vec<Digest32>,
    ) -> Result<RevocationStatusList, DeKyxError> {
        let mut list = RevocationStatusList {
            issuer_id: self.definition.issuer_id,
            issuer_key_epoch: self.definition.key_epoch,
            status_epoch,
            effective_at,
            valid_until,
            revoked_credentials,
            signature: SignatureBytes {
                first: ZERO,
                second: ZERO,
                pq: Vec::new(),
            },
        };
        list.canonicalize()?;
        list.signature = SignatureBytes::from_signature(
            self.signing_key
                .sign_hybrid(KeyPurpose::Attestation, &list.statement_digest()?)
                .map_err(|_| DeKyxError::InvalidStatusListSignature)?,
        );
        Ok(list)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RevocationStatusList {
    pub issuer_id: Identifier,
    pub issuer_key_epoch: u64,
    pub status_epoch: u64,
    pub effective_at: u64,
    pub valid_until: u64,
    pub revoked_credentials: Vec<Digest32>,
    pub signature: SignatureBytes,
}

impl RevocationStatusList {
    pub(crate) fn canonicalize(&mut self) -> Result<(), DeKyxError> {
        self.revoked_credentials.sort_unstable();
        if self.revoked_credentials.len() > 1_000_000
            || self.revoked_credentials.contains(&ZERO)
            || self
                .revoked_credentials
                .windows(2)
                .any(|pair| pair[0] == pair[1])
        {
            return Err(DeKyxError::InvalidStatusList);
        }
        Ok(())
    }

    pub fn statement_digest(&self) -> Result<Digest32, DeKyxError> {
        if self.issuer_id == ZERO
            || self.issuer_key_epoch == 0
            || self.status_epoch == 0
            || self.effective_at == 0
            || self.effective_at > self.valid_until
            || self.revoked_credentials.len() > 1_000_000
            || self.revoked_credentials.contains(&ZERO)
            || self
                .revoked_credentials
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(DeKyxError::InvalidStatusList);
        }
        let mut hash = Sha256::new();
        hash.update(STATUS_DOMAIN);
        hash.update(self.issuer_id);
        hash.update(self.issuer_key_epoch.to_be_bytes());
        hash.update(self.status_epoch.to_be_bytes());
        hash.update(self.effective_at.to_be_bytes());
        hash.update(self.valid_until.to_be_bytes());
        hash.update((self.revoked_credentials.len() as u32).to_be_bytes());
        for credential in &self.revoked_credentials {
            hash.update(credential);
        }
        Ok(hash.finalize().into())
    }

    pub(crate) fn verify(&self, issuer: &IssuerDefinition, now: u64) -> Result<(), DeKyxError> {
        if now < self.effective_at || now > self.valid_until {
            return Err(DeKyxError::InvalidStatusList);
        }
        self.verify_signature(issuer)
    }

    /// Checks issuer identity and signature without the effective window.
    pub fn verify_signature(&self, issuer: &IssuerDefinition) -> Result<(), DeKyxError> {
        if self.issuer_id != issuer.issuer_id || self.issuer_key_epoch != issuer.key_epoch {
            return Err(DeKyxError::InvalidStatusList);
        }
        issuer.validate()?;
        HybridVerifier
            .verify_hybrid(
                KeyPurpose::Attestation,
                &issuer.hybrid_public_key(),
                &self.statement_digest()?,
                &self.signature.signature(),
            )
            .map_err(|_| DeKyxError::InvalidStatusListSignature)
    }
}

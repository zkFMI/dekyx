use super::*;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PresentationContext {
    pub scope_digest: Digest32,
    pub audience_digest: Digest32,
    pub action_digest: Digest32,
    pub request_digest: Digest32,
    pub challenge_nonce: Identifier,
    pub valid_until: u64,
}

impl PresentationContext {
    pub fn digest(&self) -> Result<Digest32, DeKyxError> {
        if [
            self.scope_digest,
            self.audience_digest,
            self.action_digest,
            self.request_digest,
            self.challenge_nonce,
        ]
        .contains(&ZERO)
            || self.valid_until == 0
        {
            return Err(DeKyxError::InvalidPresentationContext);
        }
        let mut hash = Sha256::new();
        hash.update(CONTEXT_DOMAIN);
        hash.update(self.scope_digest);
        hash.update(self.audience_digest);
        hash.update(self.action_digest);
        hash.update(self.request_digest);
        hash.update(self.challenge_nonce);
        hash.update(self.valid_until.to_be_bytes());
        Ok(hash.finalize().into())
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AnonymousPresentation {
    pub credential: Credential,
    pub context: PresentationContext,
    pub qualifications: Vec<QualificationProof>,
    pub nullifier: [u8; 32],
    pub announcement_commitment: [u8; 32],
    pub announcement_nullifier: [u8; 32],
    pub response_subject: [u8; 32],
    pub response_blinding: [u8; 32],
    pub holder_signature: Vec<u8>,
}

impl AnonymousPresentation {
    pub fn create<R: RngCore + CryptoRng>(
        credential: Credential,
        witness: &CredentialWitness,
        context: PresentationContext,
        required: &[Qualification],
        rng: &mut R,
    ) -> Result<Self, DeKyxError> {
        if credential.subject_commitment != witness.subject_commitment()
            || credential.holder_public_key != witness.holder_public_key()
            || credential.holder_suite != witness.holder_suite()
            || credential.scope_digest != context.scope_digest
            || context.valid_until > credential.valid_until
        {
            return Err(DeKyxError::MismatchedWitnessOrContext);
        }
        let qualifications = required
            .iter()
            .map(|qualification| witness.qualification_proof(qualification))
            .collect::<Result<Vec<_>, _>>()?;
        let nullifier = witness.scope_nullifier(&context.scope_digest);
        let nonce_subject = Scalar::random(&mut *rng);
        let nonce_blinding = Scalar::random(&mut *rng);
        let announcement_commitment = (RISTRETTO_BASEPOINT_POINT * nonce_subject
            + blinding_generator() * nonce_blinding)
            .compress()
            .to_bytes();
        let announcement_nullifier = (nullifier_generator(&context.scope_digest) * nonce_subject)
            .compress()
            .to_bytes();
        let challenge = proof_challenge(
            &credential,
            &context,
            &qualifications,
            &nullifier,
            &announcement_commitment,
            &announcement_nullifier,
        )?;
        let mut presentation = Self {
            credential,
            context,
            qualifications,
            nullifier,
            announcement_commitment,
            announcement_nullifier,
            response_subject: (nonce_subject + challenge * witness.subject_secret).to_bytes(),
            response_blinding: (nonce_blinding + challenge * witness.blinding).to_bytes(),
            holder_signature: Vec::new(),
        };
        presentation.holder_signature = witness
            .holder_key
            .sign(KeyPurpose::Order, &presentation.holder_signing_message()?)
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        Ok(presentation)
    }

    pub fn digest(&self) -> Result<Digest32, DeKyxError> {
        if self.holder_signature.len() != ML_DSA_65_SIG_BYTES {
            return Err(DeKyxError::InvalidAnonymousProof);
        }
        Ok(digest_fields(
            PRESENTATION_DOMAIN,
            &[&self.holder_signing_message()?, &self.holder_signature],
        ))
    }

    pub fn holder_signing_message(&self) -> Result<Digest32, DeKyxError> {
        let mut hash = Sha256::new();
        hash.update(b"DEKYX:HOLDER-PRESENTATION:v2");
        hash.update(self.credential.digest()?);
        hash.update(self.context.digest()?);
        hash.update(self.nullifier);
        hash.update(self.announcement_commitment);
        hash.update(self.announcement_nullifier);
        hash.update(self.response_subject);
        hash.update(self.response_blinding);
        hash.update((self.qualifications.len() as u64).to_be_bytes());
        for proof in &self.qualifications {
            hash.update(proof.qualification.leaf_digest()?);
            hash.update(proof.index.to_be_bytes());
            hash.update(proof.total.to_be_bytes());
            hash.update((proof.siblings.len() as u64).to_be_bytes());
            for sibling in &proof.siblings {
                hash.update(sibling);
            }
        }
        Ok(hash.finalize().into())
    }

    pub fn subject_line_id(&self) -> Result<Digest32, DeKyxError> {
        let mut hash = Sha256::new();
        hash.update(SUBJECT_LINE_DOMAIN);
        hash.update(self.credential.issuer_id);
        hash.update(self.credential.scope_digest);
        hash.update(self.credential.policy_digest);
        hash.update(self.nullifier);
        Ok(hash.finalize().into())
    }

    pub(crate) fn verify_proof(&self) -> Result<(), DeKyxError> {
        MlDsa65Verifier
            .verify(
                KeyPurpose::Order,
                &self.credential.holder_public_key,
                &self.holder_signing_message()?,
                &self.holder_signature,
            )
            .map_err(|_| DeKyxError::InvalidAnonymousProof)?;
        let commitment = decompress_non_identity(self.credential.subject_commitment)?;
        let nullifier = decompress_non_identity(self.nullifier)?;
        let announce_commitment = decompress_point(self.announcement_commitment)?;
        let announce_nullifier = decompress_point(self.announcement_nullifier)?;
        let response_subject = canonical_scalar(self.response_subject)?;
        let response_blinding = canonical_scalar(self.response_blinding)?;
        let challenge = proof_challenge(
            &self.credential,
            &self.context,
            &self.qualifications,
            &self.nullifier,
            &self.announcement_commitment,
            &self.announcement_nullifier,
        )?;
        if RISTRETTO_BASEPOINT_POINT * response_subject + blinding_generator() * response_blinding
            != announce_commitment + commitment * challenge
            || nullifier_generator(&self.context.scope_digest) * response_subject
                != announce_nullifier + nullifier * challenge
        {
            return Err(DeKyxError::InvalidAnonymousProof);
        }
        Ok(())
    }
}

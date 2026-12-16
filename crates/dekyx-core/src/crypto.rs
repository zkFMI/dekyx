use super::*;

pub fn qualification_root(qualifications: &[Qualification]) -> Result<Digest32, DeKyxError> {
    let canonical = canonical_qualifications(qualifications)?;
    let mut level = canonical
        .iter()
        .map(Qualification::leaf_digest)
        .collect::<Result<Vec<_>, _>>()?;
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let right = pair.get(1).unwrap_or(&pair[0]);
            next.push(qualification_node(&pair[0], right));
        }
        level = next;
    }
    Ok(level[0])
}

pub fn qualification_proof(
    qualifications: &[Qualification],
    target: &Qualification,
) -> Result<QualificationProof, DeKyxError> {
    let canonical = canonical_qualifications(qualifications)?;
    let mut position = canonical
        .iter()
        .position(|value| value == target)
        .ok_or(DeKyxError::MissingQualification)?;
    let index = position;
    let total = canonical.len();
    let mut level = canonical
        .iter()
        .map(Qualification::leaf_digest)
        .collect::<Result<Vec<_>, _>>()?;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sibling = if position % 2 == 0 {
            *level.get(position + 1).unwrap_or(&level[position])
        } else {
            level[position - 1]
        };
        siblings.push(sibling);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            next.push(qualification_node(
                &pair[0],
                pair.get(1).unwrap_or(&pair[0]),
            ));
        }
        position /= 2;
        level = next;
    }
    Ok(QualificationProof {
        qualification: target.clone(),
        index: index as u32,
        total: total as u32,
        siblings,
    })
}

pub(crate) fn canonical_qualifications(
    qualifications: &[Qualification],
) -> Result<Vec<Qualification>, DeKyxError> {
    if qualifications.is_empty() || qualifications.len() > 256 {
        return Err(DeKyxError::InvalidQualification);
    }
    let mut canonical = qualifications.to_vec();
    for qualification in &canonical {
        qualification.validate()?;
    }
    canonical.sort();
    if canonical.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(DeKyxError::InvalidQualification);
    }
    Ok(canonical)
}

pub(crate) fn qualification_node(left: &Digest32, right: &Digest32) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(QUALIFICATION_NODE_DOMAIN);
    hash.update(left);
    hash.update(right);
    hash.finalize().into()
}

pub(crate) fn issuance_challenge(
    request: &CredentialRequest,
    announcement_commitment: &[u8; 32],
) -> Result<Scalar, DeKyxError> {
    let mut hash = Sha512::new();
    hash.update(ISSUANCE_PROOF_DOMAIN);
    hash.update(request.statement_digest()?);
    hash.update(announcement_commitment);
    Ok(Scalar::from_hash(hash))
}

pub(crate) fn proof_challenge(
    credential: &Credential,
    context: &PresentationContext,
    qualifications: &[QualificationProof],
    nullifier: &[u8; 32],
    announcement_commitment: &[u8; 32],
    announcement_nullifier: &[u8; 32],
) -> Result<Scalar, DeKyxError> {
    let mut hash = Sha512::new();
    hash.update(PROOF_DOMAIN);
    hash.update(credential.digest()?);
    hash.update(context.digest()?);
    hash.update(nullifier);
    hash.update(announcement_commitment);
    hash.update(announcement_nullifier);
    for proof in qualifications {
        hash.update(proof.qualification.leaf_digest()?);
        hash.update(proof.index.to_be_bytes());
        hash.update(proof.total.to_be_bytes());
        for sibling in &proof.siblings {
            hash.update(sibling);
        }
    }
    Ok(Scalar::from_hash(hash))
}

pub(crate) fn issuer_key(issuer_id: &Identifier, key_epoch: u64) -> String {
    let mut out = String::with_capacity(80);
    for byte in issuer_id {
        use std::fmt::Write;
        let _ = write!(out, "{byte:02x}");
    }
    out.push(':');
    out.push_str(&key_epoch.to_string());
    out
}

pub(crate) fn blinding_generator() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(BLINDING_GENERATOR_DOMAIN)
}

pub(crate) fn nullifier_generator(scope: &Digest32) -> RistrettoPoint {
    let mut bytes = Vec::with_capacity(NULLIFIER_GENERATOR_DOMAIN.len() + scope.len());
    bytes.extend_from_slice(NULLIFIER_GENERATOR_DOMAIN);
    bytes.extend_from_slice(scope);
    RistrettoPoint::hash_from_bytes::<Sha512>(&bytes)
}

pub(crate) fn decompress_point(bytes: [u8; 32]) -> Result<RistrettoPoint, DeKyxError> {
    CompressedRistretto(bytes)
        .decompress()
        .ok_or(DeKyxError::NonCanonicalPoint)
}

pub(crate) fn decompress_non_identity(bytes: [u8; 32]) -> Result<RistrettoPoint, DeKyxError> {
    let point = decompress_point(bytes)?;
    if point.is_identity() {
        return Err(DeKyxError::NonCanonicalPoint);
    }
    Ok(point)
}

pub(crate) fn canonical_scalar(bytes: [u8; 32]) -> Result<Scalar, DeKyxError> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes))
        .ok_or(DeKyxError::NonCanonicalScalar)
}

pub(crate) fn digest_fields(domain: &[u8], fields: &[&[u8]]) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(domain);
    for field in fields {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}

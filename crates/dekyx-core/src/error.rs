use super::*;

#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum DeKyxError {
    #[error("issuer definition is invalid")]
    InvalidIssuer,
    #[error("issuer key is invalid")]
    InvalidIssuerKey,
    #[error("issuer and epoch are unknown")]
    UnknownIssuer,
    #[error("issuer epoch is already registered")]
    DuplicateIssuerEpoch,
    #[error("issuer key epoch must exceed every registered epoch and change the key")]
    InvalidKeyRotation,
    #[error("issuer key epoch was revoked, and revocation is final")]
    IssuerRevoked,
    #[error("no revocation status list was published for this issuer key epoch")]
    MissingStatusList,
    #[error("issuer is not active or authorized for this subject kind")]
    IssuerNotAuthorized,
    #[error("qualification is invalid")]
    InvalidQualification,
    #[error("required qualification is absent")]
    MissingQualification,
    #[error("qualification proof is invalid")]
    InvalidQualificationProof,
    #[error("credential is invalid")]
    InvalidCredential,
    #[error("credential signature is invalid")]
    InvalidCredentialSignature,
    #[error("credential witness is invalid")]
    InvalidWitness,
    #[error("credential issuance proof is invalid")]
    InvalidIssuanceProof,
    #[error("revocation status list is invalid")]
    InvalidStatusList,
    #[error("revocation status signature is invalid")]
    InvalidStatusListSignature,
    #[error("revocation status list is older than the credential")]
    StaleStatusList,
    #[error("credential was revoked")]
    RevokedCredential,
    #[error("presentation context is invalid")]
    InvalidPresentationContext,
    #[error("credential witness or scope context does not match")]
    MismatchedWitnessOrContext,
    #[error("presentation does not meet the requested subject, scope, policy, or attributes")]
    RequirementMismatch,
    #[error("anonymous presentation proof is invalid")]
    InvalidAnonymousProof,
    #[error("context was already consumed for this scope pseudonym")]
    ReplayedContext,
    #[error("Ristretto point is non-canonical or the identity")]
    NonCanonicalPoint,
    #[error("scalar encoding is non-canonical")]
    NonCanonicalScalar,
}

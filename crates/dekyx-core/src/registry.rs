use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectKind {
    Person,
    LegalEntity,
    Device,
    Service,
    AutonomousAgent,
}

impl SubjectKind {
    pub(crate) fn tag(self) -> u8 {
        match self {
            Self::Person => 1,
            Self::LegalEntity => 2,
            Self::Device => 3,
            Self::Service => 4,
            Self::AutonomousAgent => 5,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IssuerStatus {
    Active,
    Suspended,
    Revoked,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerDefinition {
    pub issuer_id: Identifier,
    pub key_epoch: u64,
    pub public_key: [u8; 32],
    pub pq_public_key: Vec<u8>,
    pub signature_suite: Suite,
    pub supported_subjects: BTreeSet<SubjectKind>,
    pub namespace_digest: Digest32,
    pub valid_from: u64,
    pub valid_until: u64,
    pub status: IssuerStatus,
}

impl IssuerDefinition {
    pub fn validate(&self) -> Result<(), DeKyxError> {
        if [self.issuer_id, self.public_key, self.namespace_digest].contains(&ZERO)
            || self.key_epoch == 0
            || self.signature_suite != Suite::new(SuiteId::Ed25519MlDsa65)
            || self.pq_public_key.len() != ML_DSA_65_PK_BYTES
            || self.pq_public_key.iter().all(|byte| *byte == 0)
            || self.supported_subjects.is_empty()
            || self.valid_from == 0
            || self.valid_from > self.valid_until
        {
            return Err(DeKyxError::InvalidIssuer);
        }
        VerifyingKey::from_bytes(&self.public_key).map_err(|_| DeKyxError::InvalidIssuerKey)?;
        Ok(())
    }

    pub(crate) fn hybrid_public_key(&self) -> Vec<u8> {
        [self.public_key.as_slice(), self.pq_public_key.as_slice()].concat()
    }

    pub fn active_for(&self, kind: SubjectKind, now: u64) -> bool {
        self.status == IssuerStatus::Active
            && self.valid_from <= now
            && now <= self.valid_until
            && self.supported_subjects.contains(&kind)
    }
}

/// Trust-anchor registry. Direct deserialization is intentionally disabled so
/// persisted input cannot bypass `IssuerDefinition::validate` or replace an
/// already registered issuer/key epoch.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerRegistry {
    issuers: BTreeMap<String, IssuerDefinition>,
}

impl IssuerRegistry {
    pub fn is_empty(&self) -> bool {
        self.issuers.is_empty()
    }

    pub fn definitions(&self) -> impl Iterator<Item = &IssuerDefinition> {
        self.issuers.values()
    }

    /// Highest key epoch of `issuer_id` that is active for `kind` at `now`.
    pub fn current_epoch(
        &self,
        issuer_id: &Identifier,
        kind: SubjectKind,
        now: u64,
    ) -> Option<u64> {
        self.issuers
            .values()
            .filter(|issuer| &issuer.issuer_id == issuer_id && issuer.active_for(kind, now))
            .map(|issuer| issuer.key_epoch)
            .max()
    }

    fn latest_epoch(&self, issuer_id: &Identifier) -> Option<u64> {
        self.issuers
            .values()
            .filter(|issuer| &issuer.issuer_id == issuer_id)
            .map(|issuer| issuer.key_epoch)
            .max()
    }

    pub fn register(&mut self, issuer: IssuerDefinition) -> Result<(), DeKyxError> {
        issuer.validate()?;
        let key = issuer_key(&issuer.issuer_id, issuer.key_epoch);
        if self.issuers.contains_key(&key) {
            return Err(DeKyxError::DuplicateIssuerEpoch);
        }
        self.issuers.insert(key, issuer);
        Ok(())
    }

    pub fn issuer(
        &self,
        issuer_id: &Identifier,
        key_epoch: u64,
    ) -> Result<&IssuerDefinition, DeKyxError> {
        self.issuers
            .get(&issuer_key(issuer_id, key_epoch))
            .ok_or(DeKyxError::UnknownIssuer)
    }
}

/// Serialized form of [`IssuerDirectory`]. Loading it re-runs every issuer
/// validation, epoch-ordering, and status-list signature check, so a persisted
/// directory cannot smuggle an unvalidated trust anchor or an unsigned list.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IssuerDirectoryRecord {
    pub issuers: BTreeMap<String, IssuerDefinition>,
    pub status_lists: BTreeMap<String, RevocationStatusList>,
}

/// Application-neutral trust state: every accepted issuer key epoch and the
/// latest signed revocation status list per epoch.
///
/// Key rotation registers a strictly higher epoch with a different key and
/// bounds the earlier epochs. Verification for an epoch without a published
/// status list fails closed, so an issuer must publish at least an empty list
/// before its credentials can be presented.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(into = "IssuerDirectoryRecord", try_from = "IssuerDirectoryRecord")]
pub struct IssuerDirectory {
    registry: IssuerRegistry,
    status_lists: BTreeMap<String, RevocationStatusList>,
}

impl IssuerDirectory {
    pub fn is_empty(&self) -> bool {
        self.registry.is_empty() && self.status_lists.is_empty()
    }

    pub fn registry(&self) -> &IssuerRegistry {
        &self.registry
    }

    pub fn issuer(
        &self,
        issuer_id: &Identifier,
        key_epoch: u64,
    ) -> Result<&IssuerDefinition, DeKyxError> {
        self.registry.issuer(issuer_id, key_epoch)
    }

    pub fn status_list(
        &self,
        issuer_id: &Identifier,
        key_epoch: u64,
    ) -> Option<&RevocationStatusList> {
        self.status_lists.get(&issuer_key(issuer_id, key_epoch))
    }

    /// Highest key epoch of `issuer_id` that is active for `kind` at `now`.
    pub fn current_epoch(
        &self,
        issuer_id: &Identifier,
        kind: SubjectKind,
        now: u64,
    ) -> Option<u64> {
        self.registry.current_epoch(issuer_id, kind, now)
    }

    /// Registers the first key epoch of an issuer. Later epochs must arrive
    /// through [`IssuerDirectory::rotate_key`] so the earlier epochs are bounded.
    pub fn register_issuer(&mut self, issuer: IssuerDefinition) -> Result<(), DeKyxError> {
        issuer.validate()?;
        if self.registry.latest_epoch(&issuer.issuer_id).is_some() {
            return Err(DeKyxError::InvalidKeyRotation);
        }
        self.registry.register(issuer)
    }

    /// Rotates to `next`, whose epoch must exceed every registered epoch of the
    /// same issuer and whose key must differ from the current one. Earlier
    /// epochs stay usable until `previous_valid_until` at the latest; a value
    /// before an epoch's `valid_from` revokes that epoch immediately, which is
    /// the key-compromise path.
    pub fn rotate_key(
        &mut self,
        next: IssuerDefinition,
        previous_valid_until: u64,
    ) -> Result<(), DeKyxError> {
        next.validate()?;
        let latest = self
            .registry
            .latest_epoch(&next.issuer_id)
            .ok_or(DeKyxError::UnknownIssuer)?;
        let current = self.registry.issuer(&next.issuer_id, latest)?;
        if next.key_epoch <= latest
            || next.public_key == current.public_key
            || next.pq_public_key == current.pq_public_key
        {
            return Err(DeKyxError::InvalidKeyRotation);
        }
        let next_id = next.issuer_id;
        let next_epoch = next.key_epoch;
        self.registry.register(next)?;
        for issuer in self.registry.issuers.values_mut() {
            if issuer.issuer_id != next_id || issuer.key_epoch >= next_epoch {
                continue;
            }
            if previous_valid_until < issuer.valid_from {
                issuer.status = IssuerStatus::Revoked;
            } else if previous_valid_until < issuer.valid_until {
                issuer.valid_until = previous_valid_until;
            }
        }
        Ok(())
    }

    /// Suspends, resumes or revokes one key epoch. Suspension can be lifted.
    /// Revocation is where a compromised key ends up, so it is final.
    pub fn set_status(
        &mut self,
        issuer_id: &Identifier,
        key_epoch: u64,
        status: IssuerStatus,
    ) -> Result<(), DeKyxError> {
        let issuer = self
            .registry
            .issuers
            .get_mut(&issuer_key(issuer_id, key_epoch))
            .ok_or(DeKyxError::UnknownIssuer)?;
        if issuer.status == IssuerStatus::Revoked && status != IssuerStatus::Revoked {
            return Err(DeKyxError::IssuerRevoked);
        }
        issuer.status = status;
        Ok(())
    }

    /// Accepts a status list signed by the named issuer key epoch when its
    /// status epoch is newer than the list already held for that epoch.
    pub fn publish_status_list(&mut self, list: RevocationStatusList) -> Result<(), DeKyxError> {
        let issuer = self
            .registry
            .issuer(&list.issuer_id, list.issuer_key_epoch)?;
        list.verify_signature(issuer)?;
        let key = issuer_key(&list.issuer_id, list.issuer_key_epoch);
        if self
            .status_lists
            .get(&key)
            .is_some_and(|existing| existing.status_epoch >= list.status_epoch)
        {
            return Err(DeKyxError::StaleStatusList);
        }
        self.status_lists.insert(key, list);
        Ok(())
    }

    /// Verifier for one exact issuer key epoch. Fails closed when that epoch
    /// has no published status list.
    pub fn verifier(
        &self,
        issuer_id: &Identifier,
        key_epoch: u64,
    ) -> Result<DeKyxVerifier<'_>, DeKyxError> {
        self.registry.issuer(issuer_id, key_epoch)?;
        let status_list = self
            .status_lists
            .get(&issuer_key(issuer_id, key_epoch))
            .ok_or(DeKyxError::MissingStatusList)?;
        Ok(DeKyxVerifier {
            issuers: &self.registry,
            status_list,
        })
    }
}

impl From<IssuerDirectory> for IssuerDirectoryRecord {
    fn from(directory: IssuerDirectory) -> Self {
        Self {
            issuers: directory.registry.issuers,
            status_lists: directory.status_lists,
        }
    }
}

impl TryFrom<IssuerDirectoryRecord> for IssuerDirectory {
    type Error = DeKyxError;

    fn try_from(record: IssuerDirectoryRecord) -> Result<Self, DeKyxError> {
        let mut issuers: Vec<_> = record.issuers.into_iter().collect();
        issuers.sort_by_key(|(_, issuer)| (issuer.issuer_id, issuer.key_epoch));
        let mut directory = Self::default();
        for (key, issuer) in issuers {
            if key != issuer_key(&issuer.issuer_id, issuer.key_epoch) {
                return Err(DeKyxError::InvalidIssuer);
            }
            issuer.validate()?;
            if directory
                .registry
                .latest_epoch(&issuer.issuer_id)
                .is_some_and(|latest| latest >= issuer.key_epoch)
            {
                return Err(DeKyxError::InvalidKeyRotation);
            }
            directory.registry.register(issuer)?;
        }
        for (key, list) in record.status_lists {
            if key != issuer_key(&list.issuer_id, list.issuer_key_epoch) {
                return Err(DeKyxError::InvalidStatusList);
            }
            directory.publish_status_list(list)?;
        }
        Ok(directory)
    }
}

use openmls::prelude::{
    BasicCredential, CredentialWithKey, GroupId, KeyPackage, KeyPackageIn, MlsGroup,
    MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    SenderRatchetConfiguration, StagedWelcome,
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::OpenMlsProvider;
use tls_codec::{Deserialize, Serialize};

use crate::constants::{
    MAX_FORWARD_DISTANCE, MLS_PADDING_SIZE, OUT_OF_ORDER_TOLERANCE, SYNCORE_MLS_CIPHERSUITE,
};
use crate::error::MlsError;
use crate::group::MlsGroupSession;

/// Local MLS participant identity backed by the 100% Pure-Rust `OpenMlsRustCrypto` provider.
pub struct MlsClient {
    provider: OpenMlsRustCrypto,
    credential_with_key: CredentialWithKey,
    signer: SignatureKeyPair,
}

impl MlsClient {
    pub fn new(identity: &[u8]) -> Result<Self, MlsError> {
        let provider = OpenMlsRustCrypto::default();
        let credential = BasicCredential::new(identity.to_vec());
        let signer = SignatureKeyPair::new(SYNCORE_MLS_CIPHERSUITE.signature_algorithm())
            .map_err(|err| MlsError::KeyGen(err.to_string()))?;
        signer
            .store(provider.storage())
            .map_err(|err| MlsError::KeyGen(err.to_string()))?;

        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.to_public_vec().into(),
        };

        Ok(Self {
            provider,
            credential_with_key,
            signer,
        })
    }

    pub fn identity(&self) -> &[u8] {
        self.credential_with_key.credential.serialized_content()
    }

    pub(crate) fn provider(&self) -> &OpenMlsRustCrypto {
        &self.provider
    }

    pub(crate) fn signer(&self) -> &SignatureKeyPair {
        &self.signer
    }

    /// Generates a TLS-serialized `KeyPackage` so another member can add this device/user.
    pub fn generate_key_package(&self) -> Result<Vec<u8>, MlsError> {
        let bundle = KeyPackage::builder()
            .build(
                SYNCORE_MLS_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(|err| MlsError::KeyPackage(err.to_string()))?;

        bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|err| MlsError::Codec(err.to_string()))
    }

    /// Creates a new E2EE OpenMLS group with ratchet tree extension enabled in Welcome messages.
    pub fn create_group(&self, group_id: &[u8]) -> Result<MlsGroupSession, MlsError> {
        let create_config = MlsGroupCreateConfig::builder()
            .ciphersuite(SYNCORE_MLS_CIPHERSUITE)
            .padding_size(MLS_PADDING_SIZE)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAX_FORWARD_DISTANCE,
            ))
            .use_ratchet_tree_extension(true)
            .build();

        let group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &create_config,
            GroupId::from_slice(group_id),
            self.credential_with_key.clone(),
        )
        .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        Ok(MlsGroupSession::new(group))
    }

    /// Joins an existing E2EE OpenMLS group from a TLS-serialized `Welcome` message.
    pub fn join_from_welcome(&self, welcome_bytes: &[u8]) -> Result<MlsGroupSession, MlsError> {
        let mut cursor = welcome_bytes;
        let mls_in = MlsMessageIn::tls_deserialize(&mut cursor)
            .map_err(|err| MlsError::Codec(err.to_string()))?;
        let MlsMessageBodyIn::Welcome(welcome) = mls_in.extract() else {
            return Err(MlsError::GroupOp("expected MLS Welcome message".to_owned()));
        };

        let join_config = MlsGroupJoinConfig::builder()
            .padding_size(MLS_PADDING_SIZE)
            .sender_ratchet_configuration(SenderRatchetConfiguration::new(
                OUT_OF_ORDER_TOLERANCE,
                MAX_FORWARD_DISTANCE,
            ))
            .use_ratchet_tree_extension(true)
            .build();

        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config, welcome, None)
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;
        let group = staged
            .into_group(&self.provider)
            .map_err(|err| MlsError::GroupOp(err.to_string()))?;

        Ok(MlsGroupSession::new(group))
    }

    pub(crate) fn parse_key_package(&self, bytes: &[u8]) -> Result<KeyPackage, MlsError> {
        let mut cursor = bytes;
        let kp_in = KeyPackageIn::tls_deserialize(&mut cursor)
            .map_err(|err| MlsError::Codec(err.to_string()))?;
        let validated = kp_in
            .validate(
                self.provider.crypto(),
                openmls::prelude::ProtocolVersion::Mls10,
            )
            .map_err(|err| MlsError::KeyPackage(err.to_string()))?;
        Ok(validated)
    }
}

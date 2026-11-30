use ml_kem::{
    Ciphertext, Decapsulate, Encapsulate, EncapsulationKey, Kem, KeyExport, MlKem1024, TryKeyInit,
    ml_kem_1024,
};
use subtle::ConstantTimeEq;
use wire_rkyv::PqxdhInitWire;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::{DOMAIN_DENIABLE_AUTH, DOMAIN_PQXDH_PREKEY_SIG, DOMAIN_PQXDH_SK, KEY_LEN};
use crate::error::CryptoError;
use crate::seed::{SecretKey32, hkdf_sha3_512_32};
use crate::signing::{HybridSignature, HybridSigner, HybridSigningKeypair, HybridVerifyingKey};

/// Long-term identity keypair combining X25519 DH with hybrid Ed25519 + ML-DSA-65 signing.
#[derive(ZeroizeOnDrop)]
pub struct IdentityKeypair {
    dh_secret: X25519StaticSecret,
    signing: HybridSigningKeypair,
}

impl IdentityKeypair {
    pub fn generate() -> Result<Self, CryptoError> {
        let mut dh_bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut dh_bytes).map_err(|_| CryptoError::RngFailed)?;
        let dh_secret = X25519StaticSecret::from(dh_bytes);
        dh_bytes.zeroize();
        let signing = HybridSigningKeypair::generate()?;
        Ok(Self { dh_secret, signing })
    }

    pub fn dh_public(&self) -> [u8; KEY_LEN] {
        X25519PublicKey::from(&self.dh_secret).to_bytes()
    }

    pub fn verifying_key(&self) -> HybridVerifyingKey {
        self.signing.verifying_key()
    }

    pub fn sign_prekey_bundle(&self, spk_pk: &[u8; KEY_LEN], kem_ek: &[u8]) -> HybridSignature {
        let transcript = prekey_bundle_transcript(spk_pk, kem_ek);
        self.signing.sign(&transcript)
    }

    pub(crate) fn dh(&self, peer_pk: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
        self.dh_secret
            .diffie_hellman(&X25519PublicKey::from(*peer_pk))
            .to_bytes()
    }
}

/// Recipient's private prekey state (signed X25519 prekey + ML-KEM-1024 decapsulation key).
#[derive(ZeroizeOnDrop)]
pub struct PreKeySecrets {
    spk_secret: X25519StaticSecret,
    kem_dk: ml_kem_1024::DecapsulationKey,
}

impl PreKeySecrets {
    pub fn generate(identity: &IdentityKeypair) -> Result<(Self, PreKeyBundle), CryptoError> {
        let mut spk_bytes = [0u8; KEY_LEN];
        getrandom::fill(&mut spk_bytes).map_err(|_| CryptoError::RngFailed)?;
        let spk_secret = X25519StaticSecret::from(spk_bytes);
        spk_bytes.zeroize();

        let spk_pk = X25519PublicKey::from(&spk_secret).to_bytes();
        let (kem_dk, kem_ek) = MlKem1024::generate_keypair();
        let kem_ek_bytes = kem_ek.to_bytes().to_vec();

        let signature = identity.sign_prekey_bundle(&spk_pk, &kem_ek_bytes);
        let bundle = PreKeyBundle {
            identity_dh_pk: identity.dh_public(),
            identity_verifying_key: identity.verifying_key(),
            signed_prekey_pk: spk_pk,
            ml_kem_1024_ek: kem_ek_bytes,
            signature,
        };

        Ok((Self { spk_secret, kem_dk }, bundle))
    }

    pub fn spk_public(&self) -> [u8; KEY_LEN] {
        X25519PublicKey::from(&self.spk_secret).to_bytes()
    }

    pub(crate) fn dh_spk(&self, peer_pk: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
        self.spk_secret
            .diffie_hellman(&X25519PublicKey::from(*peer_pk))
            .to_bytes()
    }

    pub(crate) fn decapsulate(&self, ct_bytes: &[u8]) -> Result<[u8; KEY_LEN], CryptoError> {
        let ct = Ciphertext::<MlKem1024>::try_from(ct_bytes)
            .map_err(|_| CryptoError::InvalidEncoding("invalid ML-KEM-1024 ciphertext"))?;
        let ss = self.kem_dk.decapsulate(&ct);
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(ss.as_slice());
        Ok(out)
    }
}

/// Public PQXDH prekey bundle published by a recipient.
#[derive(Clone, Debug)]
pub struct PreKeyBundle {
    pub identity_dh_pk: [u8; KEY_LEN],
    pub identity_verifying_key: HybridVerifyingKey,
    pub signed_prekey_pk: [u8; KEY_LEN],
    pub ml_kem_1024_ek: Vec<u8>,
    pub signature: HybridSignature,
}

impl PreKeyBundle {
    pub fn verify(&self) -> Result<(), CryptoError> {
        let transcript = prekey_bundle_transcript(&self.signed_prekey_pk, &self.ml_kem_1024_ek);
        self.identity_verifying_key
            .verify(&transcript, &self.signature)
    }
}

/// Initiates a PQXDH handshake (X25519 x3 + ML-KEM-1024) with cryptographic deniability.
pub fn pqxdh_initiate(
    initiator_ik: &IdentityKeypair,
    recipient_bundle: &PreKeyBundle,
) -> Result<(SecretKey32, PqxdhInitWire), CryptoError> {
    recipient_bundle.verify()?;

    let mut ek_bytes = [0u8; KEY_LEN];
    getrandom::fill(&mut ek_bytes).map_err(|_| CryptoError::RngFailed)?;
    let ek_secret = X25519StaticSecret::from(ek_bytes);
    ek_bytes.zeroize();
    let ek_public = X25519PublicKey::from(&ek_secret).to_bytes();

    let mut dh1 = initiator_ik.dh(&recipient_bundle.signed_prekey_pk);
    let mut dh2 = ek_secret
        .diffie_hellman(&X25519PublicKey::from(recipient_bundle.identity_dh_pk))
        .to_bytes();
    let mut dh3 = ek_secret
        .diffie_hellman(&X25519PublicKey::from(recipient_bundle.signed_prekey_pk))
        .to_bytes();

    let kem_ek = EncapsulationKey::<MlKem1024>::new_from_slice(&recipient_bundle.ml_kem_1024_ek)
        .map_err(|_| CryptoError::InvalidKey("invalid ML-KEM-1024 encapsulation key"))?;
    let (ct, mut ss_pq) = kem_ek.encapsulate();

    let shared_secret = derive_pqxdh_secret(&dh1, &dh2, &dh3, ss_pq.as_slice())?;
    dh1.zeroize();
    dh2.zeroize();
    dh3.zeroize();
    ss_pq.zeroize();

    let ct_vec = ct.as_slice().to_vec();
    let deniable_auth_tag = compute_deniable_auth_tag(
        &shared_secret,
        &initiator_ik.dh_public(),
        &recipient_bundle.identity_dh_pk,
        &ek_public,
        &ct_vec,
    );

    let init_wire = PqxdhInitWire {
        initiator_identity_dh_pk: initiator_ik.dh_public(),
        initiator_ephemeral_pk: ek_public,
        ml_kem_ciphertext: ct_vec,
        deniable_auth_tag,
    };
    Ok((shared_secret, init_wire))
}

/// Completes a PQXDH handshake on the recipient side and verifies the deniable MAC.
pub fn pqxdh_respond(
    recipient_ik: &IdentityKeypair,
    recipient_prekeys: &PreKeySecrets,
    init_wire: &PqxdhInitWire,
) -> Result<SecretKey32, CryptoError> {
    let mut dh1 = recipient_prekeys.dh_spk(&init_wire.initiator_identity_dh_pk);
    let mut dh2 = recipient_ik.dh(&init_wire.initiator_ephemeral_pk);
    let mut dh3 = recipient_prekeys.dh_spk(&init_wire.initiator_ephemeral_pk);
    let mut ss_pq = recipient_prekeys.decapsulate(&init_wire.ml_kem_ciphertext)?;

    let shared_secret = derive_pqxdh_secret(&dh1, &dh2, &dh3, &ss_pq)?;
    dh1.zeroize();
    dh2.zeroize();
    dh3.zeroize();
    ss_pq.zeroize();

    let expected_tag = compute_deniable_auth_tag(
        &shared_secret,
        &init_wire.initiator_identity_dh_pk,
        &recipient_ik.dh_public(),
        &init_wire.initiator_ephemeral_pk,
        &init_wire.ml_kem_ciphertext,
    );
    if !bool::from(expected_tag.ct_eq(&init_wire.deniable_auth_tag)) {
        return Err(CryptoError::DeniableAuthFailed);
    }

    Ok(shared_secret)
}

/// Computes the symmetric transcript MAC proving offline cryptographic deniability:
/// the recipient can construct an identical MAC using only `shared_secret`, never needing
/// the initiator's signing key.
pub fn compute_deniable_auth_tag(
    shared_secret: &SecretKey32,
    initiator_ik_pk: &[u8; KEY_LEN],
    recipient_ik_pk: &[u8; KEY_LEN],
    initiator_ek_pk: &[u8; KEY_LEN],
    ml_kem_ct: &[u8],
) -> [u8; KEY_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(shared_secret.as_bytes());
    hasher.update(DOMAIN_DENIABLE_AUTH);
    hasher.update(initiator_ik_pk);
    hasher.update(recipient_ik_pk);
    hasher.update(initiator_ek_pk);
    hasher.update(ml_kem_ct);
    *hasher.finalize().as_bytes()
}

fn prekey_bundle_transcript(spk_pk: &[u8; KEY_LEN], kem_ek: &[u8]) -> Vec<u8> {
    let mut transcript = Vec::with_capacity(DOMAIN_PQXDH_PREKEY_SIG.len() + KEY_LEN + kem_ek.len());
    transcript.extend_from_slice(DOMAIN_PQXDH_PREKEY_SIG);
    transcript.extend_from_slice(spk_pk);
    transcript.extend_from_slice(kem_ek);
    transcript
}

fn derive_pqxdh_secret(
    dh1: &[u8; KEY_LEN],
    dh2: &[u8; KEY_LEN],
    dh3: &[u8; KEY_LEN],
    ss_pq: &[u8],
) -> Result<SecretKey32, CryptoError> {
    let mut ikm = Vec::with_capacity(KEY_LEN * 3 + ss_pq.len());
    ikm.extend_from_slice(dh1);
    ikm.extend_from_slice(dh2);
    ikm.extend_from_slice(dh3);
    ikm.extend_from_slice(ss_pq);
    let derived = hkdf_sha3_512_32(None, &ikm, DOMAIN_PQXDH_SK)?;
    ikm.zeroize();
    Ok(SecretKey32::from_bytes(derived))
}

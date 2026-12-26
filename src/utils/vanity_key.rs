use anyhow::Result;
use byteorder::{BigEndian, ByteOrder};
use chrono::{DateTime, Utc};
use log::info;
use pgp::{
    composed::{KeyDetails, KeyType},
    crypto::{
        ecc_curve::ECCCurve, hash::HashAlgorithm, public_key::PublicKeyAlgorithm,
        sym::SymmetricKeyAlgorithm,
    },
    packet::{self, KeyFlags, UserId},
    ser::Serialize,
    types::{
        CompressionAlgorithm, KeyVersion, PublicKeyTrait, PublicParams, SecretParams, Version,
    },
    SecretKey, SecretSubkey, SignedSecretKey,
};
use rand::{CryptoRng, Rng};
use smallvec::{smallvec, SmallVec};

use super::{CipherSuite, HashPattern};

fn preferred_sym_algs() -> SmallVec<[SymmetricKeyAlgorithm; 8]> {
    smallvec![
        SymmetricKeyAlgorithm::AES256,
        SymmetricKeyAlgorithm::AES192,
        SymmetricKeyAlgorithm::AES128,
    ]
}

fn preferred_hash_algs() -> SmallVec<[HashAlgorithm; 8]> {
    smallvec![
        HashAlgorithm::SHA2_512,
        HashAlgorithm::SHA2_384,
        HashAlgorithm::SHA2_256,
        HashAlgorithm::SHA2_224,
    ]
}

fn preferred_comp_algs() -> SmallVec<[CompressionAlgorithm; 8]> {
    smallvec![
        CompressionAlgorithm::ZLIB,
        CompressionAlgorithm::BZip2,
        CompressionAlgorithm::ZIP,
        CompressionAlgorithm::Uncompressed,
    ]
}

fn build_v4_hashdata(
    created_at: u32,
    algorithm: PublicKeyAlgorithm,
    public_params: &PublicParams,
) -> Vec<u8> {
    let mut hashdata = vec![0x99, 0, 0, 0x04, 0, 0, 0, 0];
    BigEndian::write_u32(&mut hashdata[4..8], created_at);
    hashdata.push(algorithm.into());
    public_params.to_writer(&mut hashdata).unwrap();
    let packet_len = (hashdata.len() - 3) as u16;
    BigEndian::write_u16(&mut hashdata[1..3], packet_len);
    hashdata
}

/// Get the data used to calculate the fingerprint of a private key
#[cfg(test)]
fn build_secret_key_hashdata(secret_key: impl pgp::types::SecretKeyTrait) -> Vec<u8> {
    build_v4_hashdata(
        secret_key.created_at().timestamp() as u32,
        secret_key.algorithm(),
        secret_key.public_params(),
    )
}

fn primary_key_type(cipher_suite: CipherSuite) -> Option<KeyType> {
    match cipher_suite {
        CipherSuite::Ed25519 => Some(KeyType::EdDSALegacy),
        CipherSuite::EcdsaP256 => Some(KeyType::ECDSA(ECCCurve::P256)),
        CipherSuite::EcdsaP384 => Some(KeyType::ECDSA(ECCCurve::P384)),
        CipherSuite::EcdsaP521 => Some(KeyType::ECDSA(ECCCurve::P521)),
        CipherSuite::RSA2048 => Some(KeyType::Rsa(2048)),
        CipherSuite::RSA3072 => Some(KeyType::Rsa(3072)),
        CipherSuite::RSA4096 => Some(KeyType::Rsa(4096)),
        CipherSuite::Cv25519
        | CipherSuite::EcdhP256
        | CipherSuite::EcdhP384
        | CipherSuite::EcdhP521 => None,
    }
}

fn encryption_subkey_type(cipher_suite: CipherSuite) -> Option<KeyType> {
    match cipher_suite {
        CipherSuite::Ed25519 | CipherSuite::Cv25519 => Some(KeyType::ECDH(ECCCurve::Curve25519)),
        CipherSuite::EcdsaP256 | CipherSuite::EcdhP256 => Some(KeyType::ECDH(ECCCurve::P256)),
        CipherSuite::EcdsaP384 | CipherSuite::EcdhP384 => Some(KeyType::ECDH(ECCCurve::P384)),
        CipherSuite::EcdsaP521 | CipherSuite::EcdhP521 => Some(KeyType::ECDH(ECCCurve::P521)),
        CipherSuite::RSA2048 | CipherSuite::RSA3072 | CipherSuite::RSA4096 => None,
    }
}

pub struct PrimaryCandidate {
    pub cipher_suite: CipherSuite,
    pub user_id: String,
    pub key_type: KeyType,
    pub created_at: u32,
    pub public_params: PublicParams,
    pub secret_params: SecretParams,
}

impl PrimaryCandidate {
    fn new(
        cipher_suite: CipherSuite,
        user_id: String,
        created_at: u32,
        mut rng: impl Rng + CryptoRng,
    ) -> Self {
        let key_type = primary_key_type(cipher_suite)
            .expect("PrimaryCandidate only supports primary-key cipher suites");
        let (public_params, secret_params) = key_type.generate(&mut rng).unwrap();
        Self {
            cipher_suite,
            user_id,
            key_type,
            created_at,
            public_params,
            secret_params,
        }
    }

    fn hashdata(&self) -> Vec<u8> {
        build_v4_hashdata(self.created_at, self.key_type.to_alg(), &self.public_params)
    }

    fn finalize(self, timestamp: u32, mut rng: impl Rng + CryptoRng) -> VanitySecretKey {
        let dt = DateTime::<Utc>::from_timestamp(timestamp as i64, 0)
            .expect("Invalid OpenPGP v4 timestamp");

        let primary_packet = packet::SecretKey::new(
            packet::PublicKey::new(
                Version::default(),
                KeyVersion::V4,
                self.key_type.to_alg(),
                dt,
                None,
                self.public_params,
            )
            .unwrap(),
            self.secret_params,
        );

        let mut primary_flags = KeyFlags::default();
        primary_flags.set_certify(true);
        primary_flags.set_sign(true);
        if matches!(
            self.cipher_suite,
            CipherSuite::RSA2048 | CipherSuite::RSA3072 | CipherSuite::RSA4096
        ) {
            primary_flags.set_encrypt_comms(true);
            primary_flags.set_encrypt_storage(true);
        }

        let details = KeyDetails::new(
            UserId::from_str(Version::default(), &self.user_id),
            vec![],
            vec![],
            primary_flags,
            preferred_sym_algs(),
            preferred_hash_algs(),
            preferred_comp_algs(),
            smallvec![],
            None,
        );

        let mut secret_subkeys = vec![];
        if let Some(subkey_type) = encryption_subkey_type(self.cipher_suite) {
            let (sub_pub, sub_sec) = subkey_type.generate(&mut rng).unwrap();
            let sub_packet = packet::SecretSubkey::new(
                packet::PublicSubkey::new(
                    Version::default(),
                    KeyVersion::V4,
                    subkey_type.to_alg(),
                    dt,
                    None,
                    sub_pub,
                )
                .unwrap(),
                sub_sec,
            );
            let mut subkey_flags = KeyFlags::default();
            subkey_flags.set_encrypt_storage(true);
            subkey_flags.set_encrypt_comms(true);
            secret_subkeys.push(SecretSubkey::new(sub_packet, subkey_flags));
        }

        let secret_key = SecretKey::new(primary_packet, details, vec![], secret_subkeys)
            .sign(&mut rng, String::new)
            .unwrap();
        assert_eq!(secret_key.version(), KeyVersion::V4);

        VanitySecretKey {
            cipher_suite: self.cipher_suite,
            secret_key,
        }
    }
}

fn subkey_primary_type(cipher_suite: CipherSuite) -> Option<KeyType> {
    match cipher_suite {
        CipherSuite::Cv25519 => Some(KeyType::EdDSALegacy),
        CipherSuite::EcdhP256 => Some(KeyType::ECDSA(ECCCurve::P256)),
        CipherSuite::EcdhP384 => Some(KeyType::ECDSA(ECCCurve::P384)),
        CipherSuite::EcdhP521 => Some(KeyType::ECDSA(ECCCurve::P521)),
        CipherSuite::Ed25519
        | CipherSuite::EcdsaP256
        | CipherSuite::EcdsaP384
        | CipherSuite::EcdsaP521
        | CipherSuite::RSA2048
        | CipherSuite::RSA3072
        | CipherSuite::RSA4096 => None,
    }
}

pub struct SubkeyCandidate {
    pub cipher_suite: CipherSuite,
    pub user_id: String,
    pub primary_type: KeyType,
    pub subkey_type: KeyType,
    pub created_at: u32,
    pub public_params: PublicParams,
    pub secret_params: SecretParams,
}

impl SubkeyCandidate {
    fn new(
        cipher_suite: CipherSuite,
        user_id: String,
        created_at: u32,
        mut rng: impl Rng + CryptoRng,
    ) -> Self {
        let primary_type = subkey_primary_type(cipher_suite)
            .expect("SubkeyCandidate only supports subkey cipher suites");
        let subkey_type = encryption_subkey_type(cipher_suite)
            .expect("SubkeyCandidate requires an encryption subkey");
        let (public_params, secret_params) = subkey_type.generate(&mut rng).unwrap();
        Self {
            cipher_suite,
            user_id,
            primary_type,
            subkey_type,
            created_at,
            public_params,
            secret_params,
        }
    }

    fn hashdata(&self) -> Vec<u8> {
        build_v4_hashdata(
            self.created_at,
            self.subkey_type.to_alg(),
            &self.public_params,
        )
    }

    fn finalize(self, timestamp: u32, mut rng: impl Rng + CryptoRng) -> VanitySecretKey {
        let dt = DateTime::<Utc>::from_timestamp(timestamp as i64, 0)
            .expect("Invalid OpenPGP v4 timestamp");

        let (prim_pub, prim_sec) = self.primary_type.generate(&mut rng).unwrap();
        let primary_packet = packet::SecretKey::new(
            packet::PublicKey::new(
                Version::default(),
                KeyVersion::V4,
                self.primary_type.to_alg(),
                dt,
                None,
                prim_pub,
            )
            .unwrap(),
            prim_sec,
        );

        let mut primary_flags = KeyFlags::default();
        primary_flags.set_certify(true);
        primary_flags.set_sign(true);

        let details = KeyDetails::new(
            UserId::from_str(Version::default(), &self.user_id),
            vec![],
            vec![],
            primary_flags,
            preferred_sym_algs(),
            preferred_hash_algs(),
            preferred_comp_algs(),
            smallvec![],
            None,
        );

        let sub_packet = packet::SecretSubkey::new(
            packet::PublicSubkey::new(
                Version::default(),
                KeyVersion::V4,
                self.subkey_type.to_alg(),
                dt,
                None,
                self.public_params,
            )
            .unwrap(),
            self.secret_params,
        );
        let mut subkey_flags = KeyFlags::default();
        subkey_flags.set_encrypt_storage(true);
        subkey_flags.set_encrypt_comms(true);

        let secret_key = SecretKey::new(
            primary_packet,
            details,
            vec![],
            vec![SecretSubkey::new(sub_packet, subkey_flags)],
        )
        .sign(&mut rng, String::new)
        .unwrap();
        assert_eq!(secret_key.version(), KeyVersion::V4);

        VanitySecretKey {
            cipher_suite: self.cipher_suite,
            secret_key,
        }
    }
}

/// Candidate held in memory while GPU searches timestamps.
/// Defers companion key generation and OpenPGP self-signing until a match is found.
pub enum VanityCandidate {
    Primary(PrimaryCandidate),
    Subkey(SubkeyCandidate),
}

impl VanityCandidate {
    pub fn new(
        cipher_suite: CipherSuite,
        user_id: String,
        initial_timestamp: u32,
        rng: impl Rng + CryptoRng,
    ) -> Self {
        if primary_key_type(cipher_suite).is_some() {
            Self::Primary(PrimaryCandidate::new(
                cipher_suite,
                user_id,
                initial_timestamp,
                rng,
            ))
        } else {
            Self::Subkey(SubkeyCandidate::new(
                cipher_suite,
                user_id,
                initial_timestamp,
                rng,
            ))
        }
    }

    pub fn hashdata(&self) -> Vec<u8> {
        match self {
            Self::Primary(c) => c.hashdata(),
            Self::Subkey(c) => c.hashdata(),
        }
    }

    pub fn finalize(self, timestamp: u32, rng: impl Rng + CryptoRng) -> VanitySecretKey {
        match self {
            Self::Primary(c) => c.finalize(timestamp, rng),
            Self::Subkey(c) => c.finalize(timestamp, rng),
        }
    }
}

pub struct VanitySecretKey {
    #[allow(dead_code)]
    pub cipher_suite: CipherSuite,
    pub secret_key: SignedSecretKey,
}

impl VanitySecretKey {
    pub fn to_armored_string(&self) -> Result<String> {
        Ok(self
            .secret_key
            .to_armored_string(pgp::ArmorOptions::default())?)
    }

    pub fn check_pattern(&self, pattern: &HashPattern) -> bool {
        if pattern.is_match(self.secret_key.fingerprint().as_bytes()) {
            return true;
        }

        for subkey in &self.secret_key.secret_subkeys {
            if pattern.is_match(subkey.fingerprint().as_bytes()) {
                return true;
            }
        }

        false
    }

    pub fn log_state(&self, no_secret_key_logging: bool) {
        if no_secret_key_logging {
            info!("Get a vanity key!");
        } else {
            info!(
                "Get a vanity key: \n{}",
                self.to_armored_string().unwrap_or_default()
            );
        }
        info!(
            "Created at: {} ({})",
            self.secret_key
                .created_at()
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
            self.secret_key.created_at().timestamp(),
        );
        info!(
            "Fingerprint #0: {}",
            hex::encode_upper(self.secret_key.fingerprint().as_bytes())
        );
        for (i, subkey) in self.secret_key.secret_subkeys.iter().enumerate() {
            info!(
                "Fingerprint #{}: {}",
                i + 1,
                hex::encode_upper(subkey.fingerprint().as_bytes())
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::thread_rng;

    #[test]
    fn primary_candidate_hashdata_matches_finalized_key() {
        let mut rng = thread_rng();
        let initial_ts = 1_790_000_000u32;
        let hit_ts = 1_785_123_456u32;
        let candidate = VanityCandidate::new(
            CipherSuite::Ed25519,
            "Test <test@example.com>".to_string(),
            initial_ts,
            &mut rng,
        );
        let mut expected_hashdata = candidate.hashdata();
        BigEndian::write_u32(&mut expected_hashdata[4..8], hit_ts);

        let finalized = candidate.finalize(hit_ts, &mut rng);
        assert_eq!(
            build_secret_key_hashdata(&finalized.secret_key),
            expected_hashdata
        );
        assert_eq!(finalized.secret_key.created_at().timestamp(), hit_ts as i64);
        assert_eq!(finalized.secret_key.secret_subkeys.len(), 1);
        assert!(finalized.to_armored_string().is_ok());
    }

    #[test]
    fn subkey_candidate_hashdata_matches_finalized_key() {
        let mut rng = thread_rng();
        let initial_ts = 1_790_000_000u32;
        let hit_ts = 1_785_123_456u32;
        for suite in [
            CipherSuite::Cv25519,
            CipherSuite::EcdhP256,
            CipherSuite::EcdhP384,
            CipherSuite::EcdhP521,
        ] {
            let candidate = VanityCandidate::new(
                suite,
                "Test <test@example.com>".to_string(),
                initial_ts,
                &mut rng,
            );
            let mut expected_hashdata = candidate.hashdata();
            BigEndian::write_u32(&mut expected_hashdata[4..8], hit_ts);

            let finalized = candidate.finalize(hit_ts, &mut rng);
            assert_eq!(finalized.secret_key.secret_subkeys.len(), 1);
            assert_eq!(
                build_secret_key_hashdata(&finalized.secret_key.secret_subkeys[0]),
                expected_hashdata,
                "subkey hashdata mismatch for {suite}"
            );
            assert_eq!(finalized.secret_key.created_at().timestamp(), hit_ts as i64);
            assert_eq!(
                finalized.secret_key.secret_subkeys[0]
                    .created_at()
                    .timestamp(),
                hit_ts as i64
            );
            assert!(finalized.to_armored_string().is_ok());
        }
    }
}

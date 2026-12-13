//! [`ShrincsBackend`] over the `bdk_shrincs` crate, a transcription of the SHRINCS
//! reference implementation checked against the specification's test vectors.

use bdk_shrincs::{PublicKey, SecretKey, Structure};

use crate::shrincs::{
    ShrincsBackend, ShrincsKeyPair, ShrincsPublicKey, ShrincsSeed, SHRINCS_CONTEXT, UXMSS_DEPTH,
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("bdk_shrincs: {0}")]
    Backend(#[from] bdk_shrincs::Error),
}

#[derive(Debug, Clone, Copy, Default)]
pub struct BdkShrincs;

impl ShrincsBackend for BdkShrincs {
    type SecretKey = SecretKey;
    type Error = Error;

    fn keygen(&self, seed: &ShrincsSeed) -> Result<ShrincsKeyPair<SecretKey>, Error> {
        let (secret_key, public_key) =
            bdk_shrincs::keygen(seed.as_bytes(), Structure::unbalanced(UXMSS_DEPTH))?;
        Ok(ShrincsKeyPair {
            public_key: ShrincsPublicKey(public_key.to_bytes()),
            secret_key,
        })
    }

    fn sign_stateless(&self, secret_key: &SecretKey, message: &[u8; 32]) -> Result<Vec<u8>, Error> {
        Ok(bdk_shrincs::sign(
            message,
            SHRINCS_CONTEXT,
            secret_key,
            None,
            None,
        )?)
    }

    fn verify(&self, public_key: &ShrincsPublicKey, message: &[u8; 32], signature: &[u8]) -> bool {
        bdk_shrincs::verify(
            message,
            signature,
            SHRINCS_CONTEXT,
            &PublicKey::from_bytes(public_key.0),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use bitcoin::{bip32::DerivationPath, hex::FromHex};

    use crate::shrincs::{
        bdk::BdkShrincs, derive_shrincs_seed, ShrincsBackend, ShrincsPublicKey, ShrincsSeed,
        SHRINCS_CONTEXT, UXMSS_DEPTH,
    };

    // The `uxmss-255` row of the specification's keygen.csv, whose fingerprint is
    // bb95274a3fdcca72c7743fe0f4336827e62bab92f8a048320edacfc0548f672a.
    const VECTOR_SEED: &str = "da5224d25101b32ec768fe5d206ec439c1fd6eedad5b4f07ead77a8a36b1158b18c9d2e2458f0582e6c6b00c8730d32e";
    const VECTOR_PUBLIC_KEY: &str = "18c9d2e2458f0582e6c6b00c8730d32e4f1e1570c8dba6513f40863fb1182bd03f9abe47a311611b9c19528571e21f23";

    const MESSAGE: [u8; 32] = [3; 32];

    #[test]
    fn keygen_matches_the_specification_vector() {
        let seed = ShrincsSeed(<[u8; 48]>::from_hex(VECTOR_SEED).unwrap());
        let pair = BdkShrincs.keygen(&seed).unwrap();
        assert_eq!(
            pair.public_key,
            ShrincsPublicKey::from_str(VECTOR_PUBLIC_KEY).unwrap()
        );
    }

    #[test]
    fn signatures_verify_under_the_tapscript_context() {
        let path = DerivationPath::from_str("m/87'/1'/0'/2/0/0").unwrap();
        let pair = BdkShrincs
            .keygen(&derive_shrincs_seed(&[7; 64], &path))
            .unwrap();
        let key = pair.public_key;

        // Stateful signatures, which other signers may produce, verify too.
        let first =
            bdk_shrincs::sign(&MESSAGE, SHRINCS_CONTEXT, &pair.secret_key, Some(0), None).unwrap();
        assert_eq!(first.len(), 548);
        assert!(BdkShrincs.verify(&key, &MESSAGE, &first));
        assert!(!BdkShrincs.verify(&key, &[4; 32], &first));
        assert!(!bdk_shrincs::verify(
            &MESSAGE,
            &first,
            b"",
            &bdk_shrincs::PublicKey::from_bytes(key.0)
        ));

        let last = bdk_shrincs::sign(
            &MESSAGE,
            SHRINCS_CONTEXT,
            &pair.secret_key,
            Some(UXMSS_DEPTH.into()),
            None,
        )
        .unwrap();
        assert_eq!(last.len(), 4619);
        assert!(BdkShrincs.verify(&key, &MESSAGE, &last));

        let stateless = BdkShrincs
            .sign_stateless(&pair.secret_key, &MESSAGE)
            .unwrap();
        assert_eq!(stateless.len(), 5777);
        assert!(BdkShrincs.verify(&key, &MESSAGE, &stateless));
        assert!(!BdkShrincs.verify(&ShrincsPublicKey([0; 48]), &MESSAGE, &stateless));
    }
}

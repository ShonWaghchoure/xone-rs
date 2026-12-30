//! `xone pq signer`: the reference remote signer of a PQ devnet, behind the CLI (ADR-010 section 10: the
//! CLI holds no key). The keys, the fence check and the custody service stay in this module; paths go
//! in and the validator's address comes out.

use std::path::Path;
use std::sync::Arc;

use alloy_primitives::{Address, B256};
use xone_primitives::pq_registry::Role;
use xone_primitives::{CryptoError, Domain, Signer};
use xone_signer::custody;

/// The chain ids that the PQ devnet tools refuse: Ethereum mainnet and the two XDC networks.
pub fn refuse_live_chain(chain_id: u64, why: &str) -> Result<(), String> {
    if matches!(chain_id, 1 | 50 | 51) {
        return Err(format!("refused on chain id {chain_id}: {why}"));
    }
    Ok(())
}

/// What `xone pq signer` is started with. Each error names the flag of its field.
pub struct Config<'a> {
    /// `--chainid`
    pub chain_id: u64,
    /// `--keystore`: the validator's ECDSA keystore.
    pub keystore: &'a Path,
    /// `--password`: of the keystore and the three role keys.
    pub password_file: &'a Path,
    /// `--pq.keyfile`: `<prefix>-seal.json`; its vote and timeout siblings are read too.
    pub seal_key_file: &'a str,
    /// `--state-dir`: where the fence file is.
    pub state_dir: &'a Path,
    /// `--init-fence`: write a missing fence file at 0 instead of refusing it.
    pub init_fence: bool,
    /// `--socket`
    pub socket: &'a Path,
}

/// The validator's ECDSA key as the custody service reads it.
struct Ecdsa<S> {
    address: Address,
    signer: S,
}

impl<S: Signer + Send + Sync> custody::KeyBackend for Ecdsa<S> {
    fn address(&self) -> Address {
        self.address
    }
    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError> {
        let s = self.signer.sign(Domain::VoteV2, digest)?;
        let mut rs = [0u8; 64];
        rs.copy_from_slice(s.bytes.get(..64).ok_or(CryptoError::Sign)?);
        Ok(rs)
    }
}

/// The custody service over the keys of `c`, and the validator's address. Refused on chain ids 1, 50 and
/// 51 (software keys) before a file is read. A missing fence file is refused unless `init_fence`, as for
/// the custody service.
fn open(c: &Config<'_>) -> Result<(Address, custody::Custody<impl custody::KeyBackend>), String> {
    refuse_live_chain(c.chain_id, "this signer holds software keys")?;
    let (me, signer) = crate::keystore::local_signer(c.keystore, c.password_file)?;
    let mut roles =
        crate::keystore::pq_open_role_keys_of(c.password_file, c.seal_key_file)?.into_iter();
    let mut next = |role: Role| match roles.next() {
        Some((r, k)) if r == role => Ok(k),
        _ => Err("--pq.keyfile: the role keys are not in seal, vote, timeout order".to_string()),
    };
    let (seal, vote, timeout) = (next(Role::Seal)?, next(Role::Vote)?, next(Role::Timeout)?);
    let pq = xone_consensus::v2::hybrid::RoleKeys::new(vote, timeout, seal)?;
    let state = |e: std::io::Error| format!("--state-dir {}: {e}", c.state_dir.display());
    custody::check_fence_file(c.state_dir, me, c.init_fence).map_err(state)?;
    let key = Ecdsa {
        address: me,
        signer,
    };
    let service = custody::Custody::open(key, c.state_dir)
        .map_err(state)?
        .with_pq(Box::new(pq));
    Ok((me, service))
}

/// Serves the validator's ECDSA key and its three ML-DSA-65 role keys on a Unix socket until the process
/// stops; `ready` gets the validator's address once the socket is bound.
pub fn serve(c: &Config<'_>, ready: impl FnOnce(Address)) -> Result<(), String> {
    let (me, service) = open(c)?;
    let listener = custody::bind_unix(c.socket)?;
    ready(me);
    custody::serve_unix(Arc::new(service), listener)
        .map_err(|e| format!("--socket {}: {e}", c.socket.display()))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::keystore;
    use custody::KeyBackend as _;

    /// The service answers with the keystore's address and the public key of each role file, and the ECDSA
    /// part of a signature is the validator's. The socket itself is covered by the CLI test on Linux.
    #[test]
    fn the_service_holds_the_validators_keys() {
        use std::os::unix::fs::PermissionsExt as _;
        let d = tempfile::tempdir().unwrap();
        let pw = d.path().join("pw");
        std::fs::write(&pw, "secret").unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        let source = keystore::PasswordSource::File(pw.clone());
        let acct = keystore::create(&d.path().join("ks"), &source, true).unwrap();
        let prefix = d.path().join("role").to_str().unwrap().to_string();
        keystore::pq_keygen_role_files(&pw, &prefix, true).unwrap();
        let c = Config {
            chain_id: 5051,
            keystore: &acct.path,
            password_file: &pw,
            seal_key_file: &format!("{prefix}-seal.json"),
            state_dir: &d.path().join("state"),
            init_fence: true,
            socket: Path::new(""),
        };
        let (me, service) = open(&c).unwrap();
        assert_eq!(me, acct.address);
        assert!(service
            .handle("GET", "/v1/publicKeys", b"")
            .1
            .contains(&me.to_string()));
        let (_, keys) = service.handle("GET", "/v1/pqPublicKeys", b"");
        for role in keystore::PQ_ROLE_NAMES {
            let file = std::path::PathBuf::from(format!("{prefix}-{role}.json"));
            let label = keystore::pq_key_public_key(&file).unwrap();
            let label = alloy_primitives::hex::encode_prefixed(label);
            let want = format!(r#""domain":"xone/{role}-v2","publicKey":"{label}""#);
            assert!(keys.contains(&want), "{role}");
        }
        let (address, signer) = keystore::local_signer(&acct.path, &pw).unwrap();
        let digest = B256::repeat_byte(7);
        let rs = Ecdsa { address, signer }.sign_rs(&digest).unwrap();
        let recovers = |v: u8| {
            let sig = [&rs[..], &[v]].concat();
            xone_primitives::ecrecover(&digest, &sig) == Ok(me)
        };
        assert!(recovers(0) || recovers(1));
    }
}

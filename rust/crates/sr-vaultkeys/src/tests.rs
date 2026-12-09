use super::*;
use sr_secrets::{decrypt_secret, encrypt_secret};
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::{Arc, Mutex};

#[test]
fn provider_of_and_tag() {
    assert_eq!(provider_of("abc").unwrap(), "env");
    assert_eq!(provider_of("").unwrap(), "env");
    assert_eq!(provider_of("kp1:sealed:xyz").unwrap(), "sealed");
    assert_eq!(
        provider_of("kp1:vault_transit:vault:v1:abc").unwrap(),
        "vault_transit"
    );
    for bad in ["kp1:", "kp1:sealed", "kp1:sealed:", "kp1::x", "kp1:::"] {
        assert!(provider_of(bad).is_err(), "{bad}");
    }
    assert_eq!(tag("sealed", "p"), "kp1:sealed:p");
    assert_eq!(
        payload_of("kp1:vault_transit:vault:v1:abc", "vault_transit").unwrap(),
        "vault:v1:abc"
    );
    assert!(payload_of("kp1:sealed:p", "env").is_err());
    assert!(payload_of("plain", "env").is_err());
}

#[test]
fn derived_keys_are_distinct_and_stable() {
    let dek = [3u8; 32];
    assert_eq!(data_key(&dek, None).unwrap().as_slice(), &dek);
    let a = data_key(&dek, Some("identity-field")).unwrap();
    assert_eq!(a.len(), 32);
    assert_ne!(a.as_slice(), &dek);
    assert_eq!(a, data_key(&dek, Some("identity-field")).unwrap());
    assert_ne!(a, data_key(&dek, Some("other")).unwrap());
    assert!(data_key(&dek, Some("é")).is_err());
    let kcv = key_check_value(&[1u8; 32]);
    assert_eq!(kcv.len(), 64);
    assert_ne!(kcv, key_check_value(&[2u8; 32]));
}

fn fresh(k: usize, n: usize) -> (Vec<String>, String, [u8; 32]) {
    let key = [9u8; 32];
    let parts = sr_keyshares::split(&key, n, k).unwrap();
    let texts = parts
        .iter()
        .map(|(x, y)| sr_keyshares::encode_share(*x as i64, y, k as i64))
        .collect();
    (texts, key_check_value(&key), key)
}

#[test]
fn sealed_lifecycle() {
    let (shares, kcv, _) = fresh(3, 5);
    let now = Arc::new(Mutex::new(0.0f64));
    let c = now.clone();
    let mut v = SealedVault::with_clock(Box::new(move || *c.lock().unwrap()));
    assert_eq!(v.state(), "uninitialised");
    assert!(matches!(
        v.submit_share(&shares[0]),
        Err(VaultError::Sealed(_))
    ));
    assert!(matches!(v.wrap(&[1u8; 32]), Err(VaultError::Sealed(_))));
    v.configure(&kcv, 3);
    assert_eq!(v.state(), "sealed");
    assert!(!v.submit_share(&shares[0]).unwrap());
    assert!(matches!(
        v.submit_share(&shares[0]),
        Err(VaultError::ShareRejected(_))
    ));
    assert!(matches!(
        v.submit_share("garbage"),
        Err(VaultError::ShareRejected(_))
    ));
    assert_eq!(v.progress(), (1, 3));
    assert!(!v.submit_share(&shares[1]).unwrap());
    assert!(v.submit_share(&shares[4]).unwrap());
    assert_eq!(v.state(), "unsealed");
    let dek = [5u8; 32];
    let w = v.wrap(&dek).unwrap();
    assert!(w.starts_with("kp1:sealed:"));
    assert_eq!(v.unwrap(&w).unwrap().as_slice(), &dek);
    // tampering and foreign text never panic and never open
    let b = w.clone().into_bytes();
    for i in "kp1:sealed:".len()..b.len() {
        let mut t = b.clone();
        t[i] = if t[i] == b'A' { b'B' } else { b'A' };
        let _ = v.unwrap(&String::from_utf8(t).unwrap());
    }
    assert!(v.unwrap("kp1:env:abc").is_err());
    assert!(v.unwrap("kp1:sealed:").is_err());
    assert!(v.unwrap("kp1:sealed:AAAA").is_err());
    assert!(v.unwrap("nonsense").is_err());
    // the wrap AAD binds the provider label
    let raw = sr_secrets::seal(&dek, &[0u8; 32], b"other").unwrap();
    use base64::Engine;
    let forged = tag(
        "sealed",
        &base64::engine::general_purpose::STANDARD.encode(raw),
    );
    assert!(v.unwrap(&forged).is_err());
    v.seal();
    assert!(matches!(v.unwrap(&w), Err(VaultError::Sealed(_))));
    // pending shares expire
    assert!(!v.submit_share(&shares[0]).unwrap());
    *now.lock().unwrap() = PENDING_SHARE_TTL + 1.0;
    assert_eq!(v.progress().0, 0);
}

#[test]
fn wrong_shares_fail_key_check_and_keep_sealed() {
    let (_, kcv, _) = fresh(2, 3);
    let other = sr_keyshares::split(&[1u8; 32], 3, 2).unwrap();
    let mut v = SealedVault::default();
    v.configure(&kcv, 2);
    let t: Vec<String> = other
        .iter()
        .map(|(x, y)| sr_keyshares::encode_share(*x as i64, y, 2))
        .collect();
    assert!(!v.submit_share(&t[0]).unwrap());
    assert!(matches!(
        v.submit_share(&t[1]),
        Err(VaultError::KeyCheckFailed(_))
    ));
    assert_eq!(v.state(), "sealed");
    assert_eq!(v.progress().0, 0);
    // a share from a different split (threshold) is rejected up front
    let k3 = sr_keyshares::split(&[9u8; 32], 3, 3).unwrap();
    assert!(matches!(
        v.submit_share(&sr_keyshares::encode_share(1, &k3[0].1, 3)),
        Err(VaultError::ShareRejected(_))
    ));
    // reconfiguring with a new kcv seals
    let (shares, kcv2, _) = fresh(2, 3);
    v.configure(&kcv2, 2);
    v.submit_share(&shares[0]).unwrap();
    assert!(v.submit_share(&shares[1]).unwrap());
    v.configure(&kcv2, 2);
    assert_eq!(v.state(), "unsealed");
    v.configure("different", 2);
    assert_eq!(v.state(), "sealed");
    v.forget();
    assert_eq!(v.state(), "uninitialised");
}

#[test]
fn new_master_key_shares_open_the_vault() {
    let (shares, kcv) = new_master_key(5, 3).unwrap();
    let mut v = SealedVault::default();
    v.configure(&kcv, 3);
    for s in &shares[..2] {
        assert!(!v.submit_share(s).unwrap());
    }
    assert!(v.submit_share(&shares[3]).unwrap());
    assert!(new_master_key(2, 3).is_err());
}

#[test]
fn env_provider_and_envelopes() {
    let kek = [4u8; 32];
    let p = EnvProvider::new(&kek);
    let (ct, w) = encrypt_envelope("pässword", None, &p).unwrap();
    assert!(!w.starts_with("kp1:"));
    assert_eq!(
        decrypt_envelope(&ct, &w, None, &p).unwrap().as_str(),
        "pässword"
    );
    // purpose-bound envelope does not open as a credential
    let (ct2, w2) = encrypt_envelope("totp", Some(IDENTITY_FIELD), &p).unwrap();
    assert!(decrypt_envelope(&ct2, &w2, None, &p).is_err());
    assert_eq!(
        decrypt_envelope(&ct2, &w2, Some(IDENTITY_FIELD), &p)
            .unwrap()
            .as_str(),
        "totp"
    );
    assert!(decrypt_envelope(&ct, "!!", None, &p).is_err());
    assert!(decrypt_envelope(&ct, &w, None, &EnvProvider::new(&[5u8; 32])).is_err());
}

#[test]
fn provider_selection_fails_closed() {
    let mut m: HashMap<String, u8> = HashMap::new();
    assert!(
        matches!(active_provider(&m, "env"), Err(VaultError::Config(e)) if e.contains("none loaded"))
    );
    m.insert("env".into(), 1);
    m.insert("sealed".into(), 2);
    assert_eq!(*active_provider(&m, "sealed").unwrap(), 2);
    assert!(
        matches!(active_provider(&m, "sealde"), Err(VaultError::Config(e)) if e.contains("env, sealed"))
    );
    assert_eq!(*provider_for(&m, "kp1:sealed:x").unwrap(), 2);
    assert_eq!(*provider_for(&m, "plain").unwrap(), 1);
    assert!(provider_for(&m, "kp1:vault_transit:x").is_err());
    assert!(provider_for(&m, "kp1:").is_err());
}

#[test]
fn transit_config_problems() {
    let ok = TransitConfig {
        addr: "https://v".into(),
        key: "k".into(),
        token: "t".into(),
        ..Default::default()
    };
    assert!(ok.problems().is_empty());
    let bad = TransitConfig::default();
    assert_eq!(bad.problems().len(), 3);
    let approle = TransitConfig {
        addr: "ftp://v".into(),
        key: "k".into(),
        role_id: "r".into(),
        secret_id: "s".into(),
        ..Default::default()
    };
    assert_eq!(
        approle.problems(),
        vec!["VAULT_ADDR must start with https:// (or http:// for a lab)".to_string()]
    );
}

// ── rewrap ──
struct Fake {
    env: [u8; 32],
    log: RefCell<Vec<String>>,
    deks: Rc<RefCell<u8>>,
}
impl RewrapCrypto for Fake {
    fn env_key(&self) -> &[u8] {
        &self.env
    }
    fn rewrap(&self, w: &str, provider: &str) -> Result<String, VaultError> {
        // stand-in vault: unwrap from env text, re-tag
        let dek =
            EnvProvider::new(&self.env).unwrap(if let Some(p) = w.strip_prefix("kp1:fake:") {
                p
            } else {
                w
            })?;
        self.log.borrow_mut().push(provider.to_string());
        if provider == ENV_PROVIDER {
            EnvProvider::new(&self.env).wrap(&dek)
        } else {
            Ok(tag("fake", &EnvProvider::new(&self.env).wrap(&dek)?))
        }
    }
    fn check(&self, _: &str, _: &str, _: Option<&str>) -> Result<bool, VaultError> {
        Ok(true)
    }
    fn new_dek(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        *self.deks.borrow_mut() += 1;
        Ok(Zeroizing::new(vec![*self.deks.borrow(); 32]))
    }
}

#[test]
fn rewrap_rules_preserve_plaintext() {
    let c = Fake {
        env: [6u8; 32],
        log: RefCell::new(vec![]),
        deks: Rc::new(RefCell::new(0)),
    };
    let envl = &LOCATIONS[0]; // envelope form
    let single = &LOCATIONS[3]; // single form
    let ident = &LOCATIONS[5];
    assert_eq!(shape(None, None).unwrap(), "empty");
    assert_eq!(shape(Some("x"), None).unwrap(), "single");
    assert_eq!(shape(Some("x"), Some("kp1:sealed:y")).unwrap(), "sealed");
    assert!(at_target(single, Some("x"), None, ENV_PROVIDER).unwrap());
    assert!(at_target(envl, Some("x"), None, ENV_PROVIDER).unwrap());
    assert!(!at_target(envl, Some("x"), None, "sealed").unwrap());
    // single -> fake provider -> back to single, for an identity-purpose field
    let secret = encrypt_secret("totp-seed", &c.env).unwrap();
    let (s2, d2) = convert(ident, &secret, None, "fake", &c).unwrap();
    let d2 = d2.unwrap();
    assert!(d2.starts_with("kp1:fake:"));
    let dek = EnvProvider::new(&c.env)
        .unwrap(&d2["kp1:fake:".len()..])
        .unwrap();
    assert_eq!(
        decrypt_secret(&s2, &data_key(&dek, Some(IDENTITY_FIELD)).unwrap())
            .unwrap()
            .as_str(),
        "totp-seed"
    );
    let (s3, d3) = convert(ident, &s2, Some(&d2), ENV_PROVIDER, &c).unwrap();
    assert_eq!(d3, None);
    assert_eq!(decrypt_secret(&s3, &c.env).unwrap().as_str(), "totp-seed");
    // envelope-form row stays an envelope under env
    let (s4, d4) = convert(envl, &s2, Some(&d2), ENV_PROVIDER, &c).unwrap();
    assert_eq!(s4, s2);
    assert!(!d4.unwrap().starts_with("kp1:"));
    // already at target: untouched
    assert_eq!(
        convert(single, "", None, "fake", &c).unwrap(),
        ("".into(), None)
    );
    assert!(opens(single, Some(&secret), None, &c).unwrap());
    assert!(!opens(single, Some("junk"), None, &c).unwrap());
    assert!(opens(envl, Some("c"), Some("kp1:fake:x"), &c).unwrap());
}

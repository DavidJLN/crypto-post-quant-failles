//! cSHAKE128 (NIST SP 800-185), écrit sur la permutation Keccak-f[1600].

use rid_hybride::{TAILLE_EMPREINTE, cshake128, empreinte};
use sha3::Shake128;
use sha3::digest::{ExtendableOutput, Update, XofReader};

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn exemple_1_de_la_nist() {
    // SP 800-185, exemples cSHAKE : cSHAKE128, 4 octets, N = "", S = "Email Signature".
    let mut sortie = [0u8; 32];
    cshake128(&[0, 1, 2, 3], b"", b"Email Signature", &mut sortie);
    assert_eq!(
        sortie.to_vec(),
        hex("C1 C3 69 25 B6 40 9A 04 F1 B5 04 FC BC A9 D8 2B
             40 17 27 7C B5 ED 2B 20 65 FC 1D 38 14 D5 AA F5")
    );
}

#[test]
fn exemple_2_de_la_nist() {
    // 200 octets (plus d'un bloc de 168), même N et S.
    let donnees: Vec<u8> = (0..200).map(|i| i as u8).collect();
    let mut sortie = [0u8; 32];
    cshake128(&donnees, b"", b"Email Signature", &mut sortie);
    assert_eq!(
        sortie.to_vec(),
        hex("C5 22 1D 50 E4 F8 22 D9 6A 2E 88 81 A9 61 42 0F
             29 4B 7B 24 FE 3D 20 94 BA ED 2C 65 24 CC 16 6B")
    );
}

#[test]
fn sans_n_ni_s_c_est_shake128() {
    for longueur in [0usize, 1, 167, 168, 169, 400] {
        let donnees: Vec<u8> = (0..longueur).map(|i| (i * 7) as u8).collect();
        let mut attendu = [0u8; 200];
        let mut h = Shake128::default();
        h.update(&donnees);
        h.finalize_xof().read(&mut attendu);
        let mut sortie = [0u8; 200];
        cshake128(&donnees, b"", b"", &mut sortie);
        assert_eq!(sortie, attendu, "{longueur} octets");
    }
}

#[test]
fn empreinte_des_manifests_drip() {
    // RFC 9575, §4.4.3 : cSHAKE128(message, 64, "", "Remote ID Auth Hash").
    let message = [0x12u8; 50];
    let mut attendu = [0u8; TAILLE_EMPREINTE];
    cshake128(&message, b"", b"Remote ID Auth Hash", &mut attendu);
    assert_eq!(empreinte(&message), attendu);
    assert_eq!(TAILLE_EMPREINTE, 8);
}

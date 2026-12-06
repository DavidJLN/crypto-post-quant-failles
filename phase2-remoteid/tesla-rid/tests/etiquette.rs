//! Tests des étiquettes : le MAC tronqué attaché à chaque message.
//!
//! étiquette = les 10 premiers octets de HMAC-SHA-256(K'_i, i || message),
//! où i est le numéro d'intervalle écrit sur 4 octets (gros-boutiste).
//! Mettre i dans le calcul empêche de recopier une étiquette d'un intervalle à l'autre.

use tesla_rid::chaine::Cle;
use tesla_rid::etiquette::{TAILLE_ETIQUETTE, calculer, verifier};

/// Clé de MAC de référence : F'(00 01 … 0f), voir tests/chaine.rs.
const CLE_MAC: Cle = [
    0x38, 0xcd, 0xa6, 0x4b, 0x51, 0x81, 0xf9, 0x79, 0xde, 0x62, 0x8d, 0x25, 0xf5, 0x8f, 0x5d, 0x92,
];
const MESSAGE: &[u8] = b"position 48.15278 2.0";

/// Calculé indépendamment avec Python :
///   hmac.new(CLE_MAC, (7).to_bytes(4,'big') + MESSAGE, hashlib.sha256).digest()[:10]
const ETIQUETTE_ATTENDUE: &str = "ea623df649be8d5f9858";

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

#[test]
fn taille_de_l_etiquette() {
    assert_eq!(TAILLE_ETIQUETTE, 10); // 80 bits, voir RESULTATS-2.1.md §5
}

#[test]
fn valeur_de_reference() {
    assert_eq!(hex(&calculer(&CLE_MAC, 7, MESSAGE)), ETIQUETTE_ATTENDUE);
}

#[test]
fn une_etiquette_correcte_est_acceptee() {
    let e = calculer(&CLE_MAC, 7, MESSAGE);
    assert!(verifier(&CLE_MAC, 7, MESSAGE, &e));
}

#[test]
fn un_message_modifie_est_refuse() {
    let e = calculer(&CLE_MAC, 7, MESSAGE);
    assert!(!verifier(&CLE_MAC, 7, b"position 48.15278 2.1", &e));
}

#[test]
fn un_autre_intervalle_est_refuse() {
    let e = calculer(&CLE_MAC, 7, MESSAGE);
    assert!(!verifier(&CLE_MAC, 8, MESSAGE, &e));
}

#[test]
fn une_autre_cle_est_refusee() {
    let e = calculer(&CLE_MAC, 7, MESSAGE);
    let mut autre = CLE_MAC;
    autre[15] ^= 0x80;
    assert!(!verifier(&autre, 7, MESSAGE, &e));
}

#[test]
fn une_etiquette_alteree_est_refusee() {
    let mut e = calculer(&CLE_MAC, 7, MESSAGE);
    e[9] ^= 1;
    assert!(!verifier(&CLE_MAC, 7, MESSAGE, &e));
}

//! Tests de l'ancrage : les paramètres du vol (dont K_0), signés UNE fois en ML-DSA-44.
//!
//! Un récepteur ne peut fabriquer un `AncrageVerifie` QUE par `ancrage::verifier` :
//! impossible, par construction, de démarrer la vérification TESLA sur un ancrage non signé.

use ml_dsa::{KeyGen, MlDsa44};
use tesla_rid::ancrage::{
    ErreurAncrage, Parametres, TAILLE_PARAMETRES, TAILLE_SIGNATURE, signature_depuis_octets,
    signature_en_octets, signer, verifier,
};

fn parametres() -> Parametres {
    Parametres {
        identifiant: *b"C5-LAB-TEST-0001\0\0\0\0",
        engagement: [7; 16],
        debut_ms: 1_000_000,
        duree_intervalle_ms: 1000,
        longueur: 3600,
        delai: 2,
    }
}

#[test]
fn taille_des_parametres() {
    // version 1 + identifiant 20 + engagement 16 + début 8 + durée 4 + longueur 4 + délai 4
    assert_eq!(TAILLE_PARAMETRES, 57);
}

#[test]
fn aller_retour_des_parametres() {
    let p = parametres();
    assert_eq!(Parametres::decoder(&p.encoder()), Ok(p));
}

#[test]
fn signature_valide_acceptee() {
    let paire = MlDsa44::from_seed(&[1u8; 32].into());
    let p = parametres();
    let sig = signer(&p, paire.signing_key());
    let verifie = verifier(&p.encoder(), &sig, paire.verifying_key()).expect("ancrage valide");
    assert_eq!(verifie.parametres(), &p);
}

#[test]
fn parametre_modifie_refuse() {
    // Un attaquant change le début du vol pour rejouer des messages plus tard : refusé.
    let paire = MlDsa44::from_seed(&[1u8; 32].into());
    let p = parametres();
    let sig = signer(&p, paire.signing_key());
    let mut triche = p;
    triche.debut_ms += 60_000;
    assert_eq!(
        verifier(&triche.encoder(), &sig, paire.verifying_key()).err(),
        Some(ErreurAncrage::SignatureInvalide)
    );
}

#[test]
fn autre_cle_refusee() {
    // Un usurpateur signe avec SA clé : le récepteur, qui connaît la clé du vrai drone, refuse.
    let vrai = MlDsa44::from_seed(&[1u8; 32].into());
    let usurpateur = MlDsa44::from_seed(&[2u8; 32].into());
    let p = parametres();
    let sig = signer(&p, usurpateur.signing_key());
    assert_eq!(
        verifier(&p.encoder(), &sig, vrai.verifying_key()).err(),
        Some(ErreurAncrage::SignatureInvalide)
    );
}

#[test]
fn parametres_absurdes_refuses_meme_signes() {
    // d = 1 ne fonctionne jamais (RFC 4082, §3.6) ; durée nulle ; chaîne vide.
    let paire = MlDsa44::from_seed(&[1u8; 32].into());
    for triche in [
        Parametres {
            delai: 1,
            ..parametres()
        },
        Parametres {
            duree_intervalle_ms: 0,
            ..parametres()
        },
        Parametres {
            longueur: 0,
            ..parametres()
        },
    ] {
        let sig = signer(&triche, paire.signing_key());
        assert_eq!(
            verifier(&triche.encoder(), &sig, paire.verifying_key()).err(),
            Some(ErreurAncrage::ParametresInvalides)
        );
    }
}

#[test]
fn signature_en_octets_aller_retour() {
    // Pour voyager dans les trames, la signature doit devenir des octets, et inversement.
    let paire = MlDsa44::from_seed(&[1u8; 32].into());
    let p = parametres();
    let sig = signer(&p, paire.signing_key());
    let octets = signature_en_octets(&sig);
    assert_eq!(TAILLE_SIGNATURE, 2420);
    assert_eq!(octets.len(), TAILLE_SIGNATURE);
    let relue = signature_depuis_octets(&octets).expect("signature relue");
    assert!(verifier(&p.encoder(), &relue, paire.verifying_key()).is_ok());
    // Mauvaise longueur : refusée sans paniquer.
    assert!(signature_depuis_octets(&octets[..2419]).is_none());
    assert!(signature_depuis_octets(&[]).is_none());
}

#[test]
fn octets_mal_formes_refuses() {
    let paire = MlDsa44::from_seed(&[1u8; 32].into());
    let p = parametres();
    let sig = signer(&p, paire.signing_key());
    let o = p.encoder();
    assert_eq!(
        verifier(&o[..56], &sig, paire.verifying_key()).err(),
        Some(ErreurAncrage::MauvaiseTaille)
    );
}

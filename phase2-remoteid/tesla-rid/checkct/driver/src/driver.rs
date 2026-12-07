//! Points d'entrée vérifiés par binsec (cargo-checkct) pour `tesla-rid`.
//!
//! Règle de cargo-checkct : ce qui sort de `PrivateRng` est SECRET ; ce qui sort de `PublicRng` (ou
//! une constante) est PUBLIC. binsec prouve, sur tous les chemins, qu'aucun branchement, aucune
//! adresse mémoire et aucune division ne dépend d'un secret.
//!
//! **Qu'est-ce qui est secret dans TESLA ?**
//! - Chez l'ÉMETTEUR : la graine K_N et toutes les clés K_i tant qu'elles ne sont pas révélées
//!   (jusqu'à l'intervalle i + d). Une fuite temporelle ici permettrait de forger des messages
//!   AVANT la révélation : c'est le cœur de l'analyse.
//! - Chez le RÉCEPTEUR : rien, en principe. Il ne vérifie une étiquette qu'avec une clé déjà
//!   révélée, donc publique. On vérifie quand même que la comparaison des étiquettes et le
//!   contrôle de la chaîne sont en temps constant (défense en profondeur : une erreur de
//!   protocole ou un autre usage de la bibliothèque ne doivent pas ouvrir de fuite).
//! - La signature ML-DSA de l'ancrage n'est PAS analysée ici : sa boucle de rejet fait varier le
//!   temps selon le secret par conception (FIPS 204 l'admet), binsec la signalerait forcément.
//!
//! Chaque point d'entrée lit d'abord une valeur publique (convention de cargo-checkct).

use crate::rng::{PrivateRng, PublicRng};
use checkct_macros::checkct;
use core::hint::black_box;
use tesla_rid::chaine::{Chaine, Cle, cle_de_mac, cle_precedente, relie};
use tesla_rid::emetteur::Emetteur;
use tesla_rid::etiquette::{Etiquette, calculer, verifier};

/// Longueur de chaîne analysée : > 64 pour que les points de reprise soient espacés de plus
/// d'un cran (⌈130/64⌉ = 3), sans faire exploser le temps d'analyse.
const N: u32 = 130;
const D: u32 = 2;
const ID: [u8; 20] = *b"C5-LAB-TEST-0001\0\0\0\0";

/// Une table quelconque, pour le témoin.
static TABLE: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = (i as u8).wrapping_mul(167);
        i += 1;
    }
    t
};

fn cle_secrete() -> Cle {
    let mut k = [0u8; 16];
    PrivateRng.fill_bytes(&mut k);
    k
}

fn message_public() -> [u8; 25] {
    let mut m = [0u8; 25];
    PublicRng.fill_bytes(&mut m);
    m
}

/// Un indice d'intervalle public, quelconque entre 1 et N + d.
fn intervalle_public() -> u32 {
    1 + PublicRng.next_u32() % (N + D)
}

/// Indices CONCRETS pour les points d'entrée qui manipulent toute la chaîne.
///
/// Pourquoi pas un indice symbolique (`intervalle_public`) ? Avec un i « quelconque », binsec doit
/// lire une clé secrète à une adresse symbolique (`points[⌈i/pas⌉]`) puis hacher une formule « si
/// k = 0 alors … sinon si k = 1 … » sur 45 clés, et explorer un chemin par nombre de crans à
/// descendre : la première version tombait en `unknown` même après 30 min. Or ce qu'on prouve,
/// c'est l'indépendance vis-à-vis du SECRET ; le temps a le droit de dépendre de i, qui est public.
/// On fixe donc i à quelques valeurs qui couvrent chaque branche du code (N = 130, pas = 3).
const INDICES_CHAINE: [u32; 3] = [
    0,   // K_0 = point de reprise n° 0, aucun hachage
    128, // point au-dessus = K_129, on descend d'un cran
    130, // K_N : le point le plus haut est la graine elle-même (130 n'est pas multiple de 3)
];
const INDICES_EMETTEUR: [u32; 3] = [
    1,         // i ≤ d : étiquette avec K_1, clé révélée = K_0 (répétée)
    100,       // cas courant : étiquette avec K_100, révèle K_98
    N + D - 1, // i > N : plus d'étiquette (zéros), révèle K_129
];

/// TÉMOIN (doit être `insecure`) : lecture d'une table à un indice secret. S'il sortait `secure`,
/// l'installation ne détecterait rien et les autres verdicts ne vaudraient rien.
#[checkct]
pub fn temoin_fuite() {
    black_box(PublicRng.next_u32());
    let secret = PrivateRng.next_u32() as u8;
    black_box(TABLE[black_box(secret) as usize]);
}

/// F et F' (HMAC-SHA-256 tronqué) sur une clé secrète : la brique de base.
#[checkct]
pub fn hachages_f_et_f_prime() {
    black_box(PublicRng.next_u32());
    let k = cle_secrete();
    black_box(cle_precedente(&k));
    black_box(cle_de_mac(&k));
}

/// Construction de la chaîne depuis une graine secrète (points de reprise), puis lecture de
/// quelques clés K_i (indices concrets, voir `INDICES_CHAINE`).
#[checkct]
pub fn chaine_et_points_de_reprise() {
    black_box(PublicRng.next_u32());
    let chaine = Chaine::nouvelle(cle_secrete(), N);
    for i in INDICES_CHAINE {
        black_box(chaine.cle(i));
    }
}

/// Calcul d'une étiquette avec K'_i secrète (côté émetteur).
#[checkct]
pub fn calcul_etiquette() {
    black_box(PublicRng.next_u32());
    let cle_mac = cle_de_mac(&cle_secrete());
    let i = intervalle_public();
    black_box(calculer(&cle_mac, i, &message_public()));
}

/// Tout l'émetteur : graine secrète, blocs de quelques intervalles (étiquette + clé révélée ;
/// indices concrets, voir `INDICES_EMETTEUR`), message public quelconque.
#[checkct]
pub fn emetteur_bloc() {
    black_box(PublicRng.next_u32());
    let e = Emetteur::nouveau(cle_secrete(), ID, 1_000_000, 1000, N, D);
    for i in INDICES_EMETTEUR {
        black_box(e.bloc(i, &message_public()));
    }
}

/// Récepteur, défense en profondeur : comparaison d'une étiquette reçue (publique) à l'étiquette
/// attendue, calculée avec une clé traitée ici comme secrète.
#[checkct]
pub fn verification_etiquette() {
    black_box(PublicRng.next_u32());
    let cle_mac = cle_de_mac(&cle_secrete());
    let i = intervalle_public();
    let mut recue: Etiquette = [0; 10];
    PublicRng.fill_bytes(&mut recue);
    black_box(verifier(&cle_mac, i, &message_public(), &recue));
}

/// Récepteur, défense en profondeur : une clé reçue (traitée comme secrète) se relie-t-elle à la
/// dernière clé connue, 5 crans plus bas ?
#[checkct]
pub fn controle_de_chaine() {
    black_box(PublicRng.next_u32());
    let mut connue = [0u8; 16];
    PublicRng.fill_bytes(&mut connue);
    black_box(relie(&cle_secrete(), 12, &connue, 7));
}

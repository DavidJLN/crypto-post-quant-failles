//! La chaîne de clés TESLA (RFC 4082, §3.2 et §3.4).
//!
//! On tire au hasard la DERNIÈRE clé, K_N (la « graine »), puis on remonte :
//!
//! ```text
//!   K_N  --F-->  K_(N-1)  --F-->  ...  --F-->  K_1  --F-->  K_0 (« engagement », signé)
//! ```
//!
//! F est à sens unique : connaître K_0 permet de VÉRIFIER une clé K_i révélée plus tard (en la
//! hachant i fois pour retomber sur K_0), mais pas de la DEVINER.
//!
//! La clé qui sert vraiment à calculer les MAC de l'intervalle i n'est pas K_i mais
//! K'_i = F'(K_i), avec une deuxième fonction F' : la RFC 4082 (§3.4) signale qu'utiliser la
//! même clé pour la chaîne et pour le MAC « peut affaiblir » le schéma.
//!
//! Les deux fonctions sont des HMAC-SHA-256 tronqués à 16 octets (comme dans la RFC :
//! F(k) = f_k(0) et F'(k) = f'_k(1), où f est une fonction pseudo-aléatoire) :
//!
//! ```text
//!   F(k)  = HMAC-SHA-256(clé = k, message = 0x00), 16 premiers octets
//!   F'(k) = HMAC-SHA-256(clé = k, message = 0x01), 16 premiers octets
//! ```

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Taille d'une clé : 128 bits (Galileo OSNMA autorise de 96 à 256 bits).
pub const TAILLE_CLE: usize = 16;

/// Une clé de la chaîne.
pub type Cle = [u8; TAILLE_CLE];

/// HMAC-SHA-256 de `octet` sous la clé `k`, tronqué à 16 octets.
fn prf(k: &Cle, octet: u8) -> Cle {
    // HMAC accepte des clés de n'importe quelle taille : `new_from_slice` ne peut pas échouer ici.
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(k).expect("HMAC accepte toute clé");
    mac.update(&[octet]);
    let complet = mac.finalize().into_bytes(); // 32 octets
    let mut sortie = [0u8; TAILLE_CLE];
    sortie.copy_from_slice(&complet[..TAILLE_CLE]);
    sortie
}

/// F : passe de K_i à K_(i-1) (on « descend » vers K_0).
pub fn cle_precedente(k: &Cle) -> Cle {
    prf(k, 0x00)
}

/// F' : la clé de MAC de l'intervalle i, K'_i = F'(K_i).
pub fn cle_de_mac(k: &Cle) -> Cle {
    prf(k, 0x01)
}

/// Applique F `n` fois.
fn descendre(k: &Cle, n: u32) -> Cle {
    let mut courante = *k;
    for _ in 0..n {
        courante = cle_precedente(&courante);
    }
    courante
}

/// La chaîne complète, côté émetteur.
///
/// Pour rester sans allocation, on ne stocke QUE la graine et on recalcule K_i à la demande
/// (N - i hachages). Pour un vol d'une heure à 1 intervalle par seconde, N = 3600 : quelques
/// millisecondes sur un microcontrôleur. Si ça devient un problème, il existe des méthodes de
/// parcours de chaîne avec des « points de reprise » (non nécessaires pour l'instant).
#[derive(Clone)]
pub struct Chaine {
    graine: Cle,
    longueur: u32,
}

impl Chaine {
    /// Crée la chaîne K_longueur = graine, …, K_0. La graine doit être tirée au hasard
    /// (générateur cryptographique) : toute la sécurité en dépend.
    pub fn nouvelle(graine: Cle, longueur: u32) -> Self {
        Self { graine, longueur }
    }

    /// N, l'indice de la dernière clé.
    pub fn longueur(&self) -> u32 {
        self.longueur
    }

    /// K_i, ou `None` si i dépasse la chaîne.
    pub fn cle(&self, i: u32) -> Option<Cle> {
        if i > self.longueur {
            return None;
        }
        Some(descendre(&self.graine, self.longueur - i))
    }

    /// K_0, le bout de la chaîne : c'est lui que l'on signe dans l'ancrage.
    pub fn engagement(&self) -> Cle {
        descendre(&self.graine, self.longueur)
    }
}

/// Vérifie qu'une clé révélée `cle_recente`, annoncée comme K_j, appartient bien à la chaîne
/// dont on connaît déjà K_v (`cle_connue`), avec j > v : F^(j-v)(cle_recente) doit valoir
/// cle_connue (RFC 4082, §3.5, étape 3).
///
/// Le nombre de hachages (j - v) dépend d'indices publics : pas de fuite. La comparaison finale,
/// elle, se fait en temps constant.
pub fn relie(cle_recente: &Cle, j: u32, cle_connue: &Cle, v: u32) -> bool {
    if j <= v {
        // On ne « vérifie » jamais en remontant le temps, ni une clé déjà connue.
        return false;
    }
    let descendue = descendre(cle_recente, j - v);
    descendue.ct_eq(cle_connue).into()
}

/// Utilisé par le récepteur : K_e calculée à partir de K_v connue (e ≤ v).
pub(crate) fn deduire(cle_connue: &Cle, v: u32, e: u32) -> Cle {
    descendre(cle_connue, v - e)
}

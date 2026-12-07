//! L'ancrage : les paramètres du vol, dont le bout de la chaîne K_0, signés UNE fois en ML-DSA-44.
//!
//! C'est la seule signature du schéma, et la seule partie qui repose sur une hypothèse
//! « asymétrique » : ML-DSA (FIPS 204) est post-quantique, contrairement à l'ECDSA qu'utilise
//! Galileo OSNMA pour la même fonction.
//!
//! Disposition des paramètres (57 octets) :
//!
//! ```text
//!   octet 0        version (1)
//!   octets 1..21   identifiant du drone (20 octets, comme l'identifiant F3411)
//!   octets 21..37  engagement K_0
//!   octets 37..45  début du vol T_0, en millisecondes (gros-boutiste)
//!   octets 45..49  durée d'un intervalle, en millisecondes
//!   octets 49..53  longueur N de la chaîne
//!   octets 53..57  délai de révélation d, en intervalles
//! ```
//!
//! L'identifiant lie la chaîne à UN drone : le récepteur devra vérifier que les messages
//! authentifiés annoncent bien cet identifiant : c'est fait par le détecteur de `rid-auth`
//! (étape 2.3c.2), qui compare le Basic ID de chaque trame bloc à cet identifiant.
//!
//! **Le type [`AncrageVerifie`] ne peut être fabriqué QUE par [`verifier`]** (son champ est
//! privé). Comme le récepteur en exige un, il est impossible, par construction, de démarrer la
//! vérification TESLA sur des paramètres dont la signature n'a pas été contrôlée.

use ml_dsa::{MlDsa44, Signature, SigningKey, VerifyingKey};

use crate::chaine::{Cle, TAILLE_CLE};

/// Taille de l'identifiant du drone.
pub const TAILLE_IDENTIFIANT: usize = 20;

/// Taille des paramètres encodés.
pub const TAILLE_PARAMETRES: usize = 1 + TAILLE_IDENTIFIANT + TAILLE_CLE + 8 + 4 + 4 + 4;

/// Version du format des paramètres.
const VERSION: u8 = 1;

/// « Contexte » ML-DSA (FIPS 204, §5.2) : une étiquette qui sépare cet usage de la clé de tout
/// autre. Une signature faite pour autre chose ne pourra jamais passer pour un ancrage.
const CONTEXTE: &[u8] = b"tesla-rid ancrage v1";

/// Clé privée du drone.
pub type CleDeSignature = SigningKey<MlDsa44>;
/// Clé publique du drone, installée à l'avance dans le récepteur (comme la racine d'OSNMA).
pub type CleDeVerification = VerifyingKey<MlDsa44>;
/// Signature de l'ancrage (2 420 octets une fois encodée).
pub type SignatureAncrage = Signature<MlDsa44>;

/// Taille d'une signature ML-DSA-44 encodée (FIPS 204, tableau 2).
pub const TAILLE_SIGNATURE: usize = 2420;

/// La signature en octets, pour la diffuser.
pub fn signature_en_octets(signature: &SignatureAncrage) -> [u8; TAILLE_SIGNATURE] {
    let mut o = [0u8; TAILLE_SIGNATURE];
    o.copy_from_slice(signature.encode().as_slice());
    o
}

/// Relit une signature reçue ; `None` si la longueur ou l'encodage ne conviennent pas. Une
/// signature relue n'est pas encore vérifiée : c'est le rôle de [`verifier`].
pub fn signature_depuis_octets(octets: &[u8]) -> Option<SignatureAncrage> {
    SignatureAncrage::try_from(octets).ok()
}

/// Les paramètres du vol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Parametres {
    /// Identifiant du drone.
    pub identifiant: [u8; TAILLE_IDENTIFIANT],
    /// K_0.
    pub engagement: Cle,
    /// T_0 : début de l'intervalle 0, en millisecondes.
    pub debut_ms: u64,
    /// Durée d'un intervalle, en millisecondes.
    pub duree_intervalle_ms: u32,
    /// N : nombre de clés utilisables (intervalles 1 à N).
    pub longueur: u32,
    /// d : la clé K_i est révélée dans l'intervalle i + d.
    pub delai: u32,
}

/// Pourquoi un ancrage est refusé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErreurAncrage {
    /// Pas exactement `TAILLE_PARAMETRES` octets.
    MauvaiseTaille,
    /// Version inconnue.
    VersionInconnue(u8),
    /// La signature ne correspond pas (paramètres modifiés, ou mauvaise clé).
    SignatureInvalide,
    /// Signés, mais inutilisables : durée nulle, chaîne vide, ou délai < 2.
    ParametresInvalides,
}

impl Parametres {
    /// Encode les paramètres : ce sont CES octets qui sont signés.
    pub fn encoder(&self) -> [u8; TAILLE_PARAMETRES] {
        let mut o = [0u8; TAILLE_PARAMETRES];
        o[0] = VERSION;
        o[1..21].copy_from_slice(&self.identifiant);
        o[21..37].copy_from_slice(&self.engagement);
        o[37..45].copy_from_slice(&self.debut_ms.to_be_bytes());
        o[45..49].copy_from_slice(&self.duree_intervalle_ms.to_be_bytes());
        o[49..53].copy_from_slice(&self.longueur.to_be_bytes());
        o[53..57].copy_from_slice(&self.delai.to_be_bytes());
        o
    }

    /// Décode des paramètres reçus (sans rien vérifier d'autre que la forme).
    pub fn decoder(o: &[u8]) -> Result<Parametres, ErreurAncrage> {
        if o.len() != TAILLE_PARAMETRES {
            return Err(ErreurAncrage::MauvaiseTaille);
        }
        if o[0] != VERSION {
            return Err(ErreurAncrage::VersionInconnue(o[0]));
        }
        // Petites aides pour lire un entier gros-boutiste à une position donnée.
        let u32_a = |p: usize| u32::from_be_bytes([o[p], o[p + 1], o[p + 2], o[p + 3]]);
        let mut debut = [0u8; 8];
        debut.copy_from_slice(&o[37..45]);
        let mut identifiant = [0u8; TAILLE_IDENTIFIANT];
        identifiant.copy_from_slice(&o[1..21]);
        let mut engagement = [0u8; TAILLE_CLE];
        engagement.copy_from_slice(&o[21..37]);
        Ok(Parametres {
            identifiant,
            engagement,
            debut_ms: u64::from_be_bytes(debut),
            duree_intervalle_ms: u32_a(45),
            longueur: u32_a(49),
            delai: u32_a(53),
        })
    }

    /// Des paramètres avec lesquels TESLA peut fonctionner.
    fn utilisables(&self) -> bool {
        // d = 1 ne fonctionne jamais : un message envoyé en fin d'intervalle arriverait après
        // la révélation de sa clé (RFC 4082, §3.6).
        self.duree_intervalle_ms > 0 && self.longueur > 0 && self.delai >= 2
    }
}

/// Signe les paramètres (côté drone, avant le vol).
///
/// Signature DÉTERMINISTE (FIPS 204, variante sans aléa) : pas besoin de générateur aléatoire
/// sur le drone pour cette opération, et le résultat est reproductible dans les tests.
pub fn signer(parametres: &Parametres, cle: &CleDeSignature) -> SignatureAncrage {
    cle.sign_deterministic(&parametres.encoder(), CONTEXTE)
        .expect("le contexte fait moins de 255 octets : la signature ne peut pas échouer")
}

/// Un ancrage dont la signature a été vérifiée. Seule [`verifier`] peut en fabriquer un.
#[derive(Clone, Debug)]
pub struct AncrageVerifie {
    parametres: Parametres,
}

impl AncrageVerifie {
    /// Les paramètres, désormais dignes de confiance.
    pub fn parametres(&self) -> &Parametres {
        &self.parametres
    }
}

/// Vérifie un ancrage reçu (côté récepteur).
///
/// Ordre des contrôles : la forme, puis la signature, puis le sens des paramètres. On vérifie
/// la signature sur les octets EXACTS reçus, avant de leur faire confiance pour quoi que ce soit.
pub fn verifier(
    octets: &[u8],
    signature: &SignatureAncrage,
    cle: &CleDeVerification,
) -> Result<AncrageVerifie, ErreurAncrage> {
    let parametres = Parametres::decoder(octets)?;
    if !cle.verify_with_context(octets, CONTEXTE, signature) {
        return Err(ErreurAncrage::SignatureInvalide);
    }
    if !parametres.utilisables() {
        return Err(ErreurAncrage::ParametresInvalides);
    }
    Ok(AncrageVerifie { parametres })
}

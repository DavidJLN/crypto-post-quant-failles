//! Côté sol : le détecteur. Il reçoit des paquets F3411 (déjà extraits du beacon) et signale ce
//! qu'il peut en dire.
//!
//! Deux phases :
//! 1. **Amorçage** : il recolle les 17 fragments de l'ancrage, puis vérifie la signature ML-DSA
//!    avec la clé publique du drone, installée à l'avance. Échec → on jette tout et on recommence
//!    au cycle suivant. Les blocs reçus pendant ce temps sont inutilisables (`BlocAvantAncrage`) :
//!    sans K_0 ni les paramètres, rien ne permet de les vérifier.
//! 2. **Vérification** : chaque trame bloc passe au récepteur TESLA de `tesla-rid`, avec comme
//!    message les octets exacts de son Basic ID et de sa Location. Avant cela, l'identifiant du
//!    Basic ID doit être celui de l'ancrage (`AutreIdentifiant` sinon).
//!
//! **Limite connue (déni de service)** : rien n'authentifie un fragment avant que l'ancrage soit
//! complet. Un attaquant qui injecte un faux fragment empêche l'ancrage de passer. Mesuré sur le
//! banc (`RESULTATS-2.3.md`, §2.3c.4) : un faux fragment toutes les 2 s suffit. C'est bien moins
//! cher qu'un brouillage. Parade proposée, pas encore faite : une liste d'empreintes des
//! fragments dans le fragment 0.

use rid_trames::auth::{PageAuth, Reassembleur};
use rid_trames::message::{BasicId, Message, Position, TypeMessage, type_de};
use rid_trames::pack::Pack;
use tesla_rid::ancrage::{
    CleDeVerification, ErreurAncrage, TAILLE_IDENTIFIANT, TAILLE_PARAMETRES,
    signature_depuis_octets, verifier,
};
use tesla_rid::format::Bloc;
use tesla_rid::recepteur::{Evenement, Raison, Recepteur};

use crate::emission::message_authentifie;
use crate::{
    NOMBRE_FRAGMENTS, SOUS_TYPE_BLOC, SOUS_TYPE_FRAGMENT, TAILLE_ANCRAGE, TAILLE_FRAGMENT,
    TAILLE_MESSAGE_AUTHENTIFIE, TYPE_AUTH,
};

/// Ce que le détecteur signale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// L'ancrage est complet et sa signature vérifiée : la vérification TESLA commence.
    AncrageComplet,
    /// L'ancrage recollé est refusé (signature, paramètres) : on recommence l'amorçage.
    AncrageRefuse(ErreurAncrage),
    /// Un bloc reçu avant l'ancrage : impossible à vérifier, ignoré.
    BlocAvantAncrage {
        /// Intervalle annoncé par le bloc.
        intervalle: u32,
    },
    /// Une trame sans authentification de notre type (ou sans aucune) : ce qu'elle dit n'est
    /// garanti par rien.
    NonAuthentifie {
        /// Son Basic ID, s'il y en a un.
        basic_id: Option<BasicId>,
        /// Sa Location, s'il y en a une.
        position: Option<Position>,
    },
    /// Une trame bloc dont le Basic ID n'annonce pas l'identifiant de l'ancrage.
    AutreIdentifiant {
        /// Le Basic ID reçu.
        basic_id: BasicId,
    },
    /// Cette position vient bien du drone de l'ancrage et n'a pas été modifiée.
    Authentifie {
        /// Intervalle de la trame authentifiée.
        intervalle: u32,
        /// Son Basic ID.
        basic_id: BasicId,
        /// Sa Location.
        position: Position,
    },
    /// Rejet par le récepteur TESLA (voir `tesla_rid::recepteur::Raison`).
    Rejete {
        /// Intervalle concerné (indice de la clé pour `CleInvalide`).
        intervalle: u32,
        /// Pourquoi.
        raison: Raison,
    },
    /// L'horloge du détecteur retarde plus que la borne : il refuse désormais tout.
    AlarmeHorloge {
        /// Le bloc qui l'a prouvé.
        intervalle: u32,
    },
    /// Paquet ou charge illisible.
    Malforme,
}

/// Le détecteur, pour UN drone dont on connaît la clé publique. `CAPACITE` : places du
/// récepteur TESLA pour les messages en attente de leur clé.
pub struct Detecteur<const CAPACITE: usize> {
    cle: CleDeVerification,
    ecart_horloge_max_ms: u64,
    ancrage: [u8; TAILLE_ANCRAGE],
    recus: [bool; NOMBRE_FRAGMENTS],
    verifie: Option<(Recepteur<CAPACITE>, [u8; TAILLE_IDENTIFIANT])>,
}

/// Le contenu d'un paquet, trié.
struct Contenu<'a> {
    basic_id: Option<&'a Message>,
    position: Option<&'a Message>,
    charge: Option<rid_trames::auth::Charge>,
}

/// Trie le paquet : premier Basic ID, Location, et la charge d'authentification recollée.
/// `None` si le paquet ou une page sont illisibles, ou si les pages ne forment pas une charge.
fn trier(octets: &[u8]) -> Option<Contenu<'_>> {
    let pack = Pack::decoder(octets).ok()?;
    let mut contenu = Contenu {
        basic_id: None,
        position: None,
        charge: None,
    };
    let mut reassembleur = Reassembleur::new();
    let mut pages = false;
    for m in pack.iter() {
        match type_de(m[0]) {
            Some(TypeMessage::BasicId) => {
                contenu.basic_id.get_or_insert(m);
            }
            Some(TypeMessage::Position) => contenu.position = Some(m),
            Some(TypeMessage::Authentification) => {
                pages = true;
                let page = PageAuth::decoder(m).ok()?;
                if let Some(c) = reassembleur.ajouter(&page) {
                    contenu.charge = Some(c);
                }
            }
            _ => {}
        }
    }
    // Des pages, mais pas de charge complète : malformé.
    if pages && contenu.charge.is_none() {
        return None;
    }
    Some(contenu)
}

impl<const CAPACITE: usize> Detecteur<CAPACITE> {
    /// Un détecteur qui attend l'ancrage du drone dont `cle` est la clé publique.
    /// `ecart_horloge_max_ms` : retard maximal de l'horloge locale (voir `Recepteur::nouveau`).
    pub fn nouveau(cle: CleDeVerification, ecart_horloge_max_ms: u64) -> Self {
        Self {
            cle,
            ecart_horloge_max_ms,
            ancrage: [0; TAILLE_ANCRAGE],
            recus: [false; NOMBRE_FRAGMENTS],
            verifie: None,
        }
    }

    /// Vrai une fois l'ancrage vérifié.
    pub fn ancrage_recu(&self) -> bool {
        self.verifie.is_some()
    }

    /// Traite un paquet reçu à l'instant `maintenant_ms` (heure locale), venu de `origine`
    /// (valeur opaque choisie par l'appelant, par exemple l'adresse de la radio émettrice).
    ///
    /// Chaque signal est rendu avec l'origine à laquelle il se rapporte. C'est en général celle
    /// du paquet traité. Mais quand un paquet révèle une clé TESLA, les messages en attente
    /// qu'elle permet de vérifier (`Authentifie`, `Rejete { EtiquetteInvalide }`…) gardent
    /// l'origine du paquet qui les PORTAIT : une falsification est attribuée à son auteur, pas
    /// au drone dont la clé a servi à la démasquer.
    pub fn traiter(
        &mut self,
        maintenant_ms: u64,
        octets: &[u8],
        origine: u64,
        rapport: &mut dyn FnMut(Signal, u64),
    ) {
        // Les signaux propres à ce paquet portent son origine.
        let mut ici = |s: Signal| rapport(s, origine);
        let Some(contenu) = trier(octets) else {
            return ici(Signal::Malforme);
        };
        let charge = match contenu.charge {
            Some(c) if c.type_auth == TYPE_AUTH => c,
            // Pas de charge de notre type : rien de garanti.
            _ => {
                return ici(Signal::NonAuthentifie {
                    basic_id: contenu.basic_id.and_then(|m| BasicId::decoder(m).ok()),
                    position: contenu.position.and_then(|m| Position::decoder(m).ok()),
                });
            }
        };
        match charge.octets() {
            [SOUS_TYPE_FRAGMENT, n, total, morceau @ ..] => {
                self.fragment(*n, *total, morceau, &mut ici)
            }
            [SOUS_TYPE_BLOC, bloc @ ..] => {
                let (Some(b), Some(p), Ok(bloc)) =
                    (contenu.basic_id, contenu.position, Bloc::decoder(bloc))
                else {
                    return ici(Signal::Malforme);
                };
                self.bloc(maintenant_ms, b, p, &bloc, origine, rapport);
            }
            _ => ici(Signal::Malforme),
        }
    }

    /// Un fragment d'ancrage.
    fn fragment(&mut self, n: u8, total: u8, morceau: &[u8], rapport: &mut dyn FnMut(Signal)) {
        let n = usize::from(n);
        let debut = n * TAILLE_FRAGMENT;
        let attendu = TAILLE_FRAGMENT.min(TAILLE_ANCRAGE.saturating_sub(debut));
        if usize::from(total) != NOMBRE_FRAGMENTS
            || n >= NOMBRE_FRAGMENTS
            || morceau.len() != attendu
        {
            return rapport(Signal::Malforme);
        }
        if self.verifie.is_some() {
            return; // ancrage déjà vérifié : les répétitions ne servent plus
        }
        self.ancrage[debut..debut + attendu].copy_from_slice(morceau);
        self.recus[n] = true;
        if self.recus.iter().all(|&r| r) {
            // Tout est là : on vérifie, puis on oublie les fragments quoi qu'il arrive.
            self.recus = [false; NOMBRE_FRAGMENTS];
            let (parametres, signature) = self.ancrage.split_at(TAILLE_PARAMETRES);
            let resultat = match signature_depuis_octets(signature) {
                Some(s) => verifier(parametres, &s, &self.cle),
                None => Err(ErreurAncrage::SignatureInvalide),
            };
            match resultat {
                Ok(ancrage) => {
                    let identifiant = ancrage.parametres().identifiant;
                    self.verifie = Some((
                        Recepteur::nouveau(ancrage, self.ecart_horloge_max_ms),
                        identifiant,
                    ));
                    rapport(Signal::AncrageComplet);
                }
                Err(e) => rapport(Signal::AncrageRefuse(e)),
            }
        }
    }

    /// Une trame bloc : Basic ID et Location bruts, bloc décodé.
    fn bloc(
        &mut self,
        maintenant_ms: u64,
        basic_id: &Message,
        position: &Message,
        bloc: &Bloc,
        origine: u64,
        rapport: &mut dyn FnMut(Signal, u64),
    ) {
        let Some((recepteur, identifiant)) = &mut self.verifie else {
            return rapport(
                Signal::BlocAvantAncrage {
                    intervalle: bloc.intervalle,
                },
                origine,
            );
        };
        let Ok(b) = BasicId::decoder(basic_id) else {
            return rapport(Signal::Malforme, origine);
        };
        if b.identifiant != *identifiant {
            return rapport(Signal::AutreIdentifiant { basic_id: b }, origine);
        }
        let message = message_authentifie(basic_id, position);
        // Ici, l'origine vient de l'événement : c'est le récepteur TESLA qui sait de quel paquet
        // venait chaque message qu'il vérifie.
        recepteur.recevoir(
            maintenant_ms,
            bloc,
            &message,
            origine,
            &mut |evenement| match evenement {
                Evenement::Authentifie {
                    intervalle,
                    message,
                    origine,
                } => {
                    let signal = match decoder_message(message) {
                        Some((basic_id, position)) => Signal::Authentifie {
                            intervalle,
                            basic_id,
                            position,
                        },
                        None => Signal::Malforme,
                    };
                    rapport(signal, origine)
                }
                Evenement::Rejete {
                    intervalle,
                    raison,
                    origine,
                } => rapport(Signal::Rejete { intervalle, raison }, origine),
                Evenement::AlarmeHorloge {
                    intervalle,
                    origine,
                } => rapport(Signal::AlarmeHorloge { intervalle }, origine),
            },
        );
    }
}

/// Basic ID et Location à partir des octets authentifiés.
fn decoder_message(octets: &[u8]) -> Option<(BasicId, Position)> {
    let o: &[u8; TAILLE_MESSAGE_AUTHENTIFIE] = octets.try_into().ok()?;
    let (b, p) = o.split_at(TAILLE_MESSAGE_AUTHENTIFIE / 2);
    Some((
        BasicId::decoder(b.try_into().ok()?).ok()?,
        Position::decoder(p.try_into().ok()?).ok()?,
    ))
}

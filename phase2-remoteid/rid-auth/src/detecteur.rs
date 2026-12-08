//! Côté sol : le détecteur. Il reçoit des paquets F3411 (déjà extraits du beacon) et signale ce
//! qu'il peut en dire.
//!
//! Deux phases :
//! 1. **Amorçage** : il recolle l'ancrage, puis vérifie la signature ML-DSA avec la clé publique
//!    du drone, installée à l'avance. Les blocs reçus pendant ce temps sont inutilisables
//!    (`BlocAvantAncrage`) : sans K_0 ni les paramètres, rien ne permet de les vérifier.
//!
//!    Pour recoller, il garde une **réserve** des derniers morceaux reçus (doublons écartés) et
//!    quelques **têtes candidates**. Une tête est complète quand, pour chacun des 17 morceaux,
//!    la réserve en contient un qui a l'empreinte annoncée : on vérifie alors la signature. Un
//!    échec ne jette que cette tête. Ainsi :
//!    - un faux morceau ne correspond à la tête d'aucun vrai drone : il est simplement ignoré ;
//!    - une fausse tête cohérente (avec ses propres morceaux) coûte UNE vérification, puis elle
//!      est jetée : le travail du détecteur croît comme le nombre de trames de l'attaquant, et
//!      non comme le nombre de combinaisons possibles ;
//!    - les têtes, les morceaux arrivent dans n'importe quel ordre ;
//!    - quand les places de têtes sont pleines, on évince celle qui a le moins de morceaux
//!      correspondants dans la réserve (à égalité, la plus ancienne) : des fausses têtes sans
//!      morceaux n'évincent pas une vraie tête déjà nourrie ;
//!    - quand la réserve est pleine, on évince d'abord un morceau qu'aucune tête candidate
//!      n'attend (le plus ancien), et seulement s'il n'y en a pas, le plus ancien de tous : des
//!      faux morceaux au hasard ne chassent plus que d'autres morceaux au hasard.
//! 2. **Vérification** : chaque trame bloc passe au récepteur TESLA de `tesla-rid`, avec comme
//!    message les octets exacts de son Basic ID et de sa Location. Avant cela, l'identifiant du
//!    Basic ID doit être celui de l'ancrage (`AutreIdentifiant` sinon).
//!
//! **Ce qui reste possible (déni de service)** : saturer la mémoire. Pour chasser les vrais
//! morceaux de la réserve, il faut y injecter, par cycle d'ancrage, plus de [`RESERVE`]
//! morceaux distincts ET attendus, donc entretenir aussi de fausses têtes qui les annoncent
//! (sans jamais les compléter, sinon chacune coûte une vérification puis disparaît). Pour
//! évincer une vraie tête, il faut des fausses têtes qui ont au moins autant de morceaux
//! qu'elle. Dans les deux cas, l'attaquant doit émettre plus que le drone : on se rapproche du
//! brouillage. Avant la tête d'empreintes, un faux fragment toutes les 2 s suffisait ; avec la
//! tête seule, environ 8 faux morceaux au hasard par seconde (`RESULTATS-2.3.md`, §2.3c.4-5).

use rid_trames::auth::{PageAuth, Reassembleur};
use rid_trames::message::{BasicId, Message, Position, TypeMessage, type_de};
use rid_trames::pack::Pack;
use tesla_rid::ancrage::{
    AncrageVerifie, CleDeVerification, ErreurAncrage, TAILLE_IDENTIFIANT, TAILLE_PARAMETRES,
    signature_depuis_octets, verifier,
};
use tesla_rid::format::Bloc;
use tesla_rid::recepteur::{Evenement, Raison, Recepteur};

use crate::emission::message_authentifie;
use crate::{
    FRAGMENTS_DONNEES, NOMBRE_FRAGMENTS, SOUS_TYPE_BLOC, SOUS_TYPE_FRAGMENT, TAILLE_ANCRAGE,
    TAILLE_EMPREINTE, TAILLE_FRAGMENT, TAILLE_MESSAGE_AUTHENTIFIE, TAILLE_TETE, TYPE_AUTH,
    empreinte,
};

/// Places de la réserve de morceaux (≈ 10 Ko). Un cycle d'ancrage en apporte 17 : la marge
/// absorbe les faux morceaux d'un attaquant modeste.
pub const RESERVE: usize = 64;
/// Têtes candidates gardées en même temps.
pub const TETES: usize = 8;

/// Un morceau d'ancrage reçu, avec son empreinte calculée à l'arrivée.
#[derive(Clone, Copy)]
struct Morceau {
    n: u8,
    longueur: u8,
    empreinte: [u8; TAILLE_EMPREINTE],
    octets: [u8; TAILLE_FRAGMENT],
    /// Numéro d'ordre de la dernière réception (pour évincer le plus ancien).
    vu: u64,
}

/// Une tête candidate : les empreintes des morceaux n° 1 à 17.
#[derive(Clone, Copy)]
struct Tete {
    empreintes: [[u8; TAILLE_EMPREINTE]; FRAGMENTS_DONNEES],
    vu: u64,
}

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
    reserve: [Option<Morceau>; RESERVE],
    tetes: [Option<Tete>; TETES],
    /// Compte les fragments reçus : sert d'horloge pour « le plus ancien ».
    compteur: u64,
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
            reserve: [None; RESERVE],
            tetes: [None; TETES],
            compteur: 0,
            verifie: None,
        }
    }

    /// Un détecteur qui a reçu l'ancrage **hors radio** (d'un registre, avant le vol ou par le
    /// réseau) : il vérifie la signature ML-DSA tout de suite, puis n'a plus besoin d'aucun
    /// fragment. Les fragments reçus ensuite par radio sont ignorés, faux compris : la réserve
    /// d'amorçage et son déni de service (2.3c.4 à 2.3c.6) disparaissent.
    pub fn avec_ancrage(
        cle: CleDeVerification,
        ecart_horloge_max_ms: u64,
        ancrage: &[u8; TAILLE_ANCRAGE],
    ) -> Result<Self, ErreurAncrage> {
        let verifie = verifier_ancrage(ancrage, &cle)?;
        let mut detecteur = Self::nouveau(cle, ecart_horloge_max_ms);
        detecteur.installer(verifie);
        Ok(detecteur)
    }

    /// Passe en vérification avec cet ancrage vérifié.
    fn installer(&mut self, ancrage: AncrageVerifie) {
        let identifiant = ancrage.parametres().identifiant;
        self.verifie = Some((
            Recepteur::nouveau(ancrage, self.ecart_horloge_max_ms),
            identifiant,
        ));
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

    /// Un fragment d'ancrage : la tête (n° 0) ou un morceau (n° 1 à 17).
    fn fragment(&mut self, n: u8, total: u8, contenu: &[u8], rapport: &mut dyn FnMut(Signal)) {
        let n = usize::from(n);
        let attendu = match n {
            0 => TAILLE_TETE,
            _ if n < NOMBRE_FRAGMENTS => {
                TAILLE_FRAGMENT.min(TAILLE_ANCRAGE - (n - 1) * TAILLE_FRAGMENT)
            }
            _ => return rapport(Signal::Malforme),
        };
        if usize::from(total) != NOMBRE_FRAGMENTS || contenu.len() != attendu {
            return rapport(Signal::Malforme);
        }
        if self.verifie.is_some() {
            return; // ancrage déjà vérifié : les répétitions ne servent plus
        }
        self.compteur += 1;
        if n == 0 {
            self.recevoir_tete(contenu, rapport);
        } else {
            self.recevoir_morceau(n, contenu, rapport);
        }
    }

    fn recevoir_tete(&mut self, contenu: &[u8], rapport: &mut dyn FnMut(Signal)) {
        let mut empreintes = [[0u8; TAILLE_EMPREINTE]; FRAGMENTS_DONNEES];
        let (morceaux, _) = contenu.as_chunks::<TAILLE_EMPREINTE>();
        empreintes.copy_from_slice(morceaux);
        // Déjà candidate (le drone répète sa tête à chaque cycle) : on la rafraîchit seulement.
        let compteur = self.compteur;
        if let Some(t) = self
            .tetes
            .iter_mut()
            .flatten()
            .find(|t| t.empreintes == empreintes)
        {
            t.vu = compteur;
            return;
        }
        // Une place libre, sinon celle de la tête la moins nourrie (à égalité, la plus ancienne).
        let place = match self.tetes.iter().position(Option::is_none) {
            Some(p) => p,
            None => (0..TETES)
                .min_by_key(|&i| self.tetes[i].map_or((0, 0), |t| (self.correspondances(&t), t.vu)))
                .unwrap_or(0),
        };
        self.tetes[place] = Some(Tete {
            empreintes,
            vu: compteur,
        });
        // Ses morceaux sont peut-être déjà tous dans la réserve.
        self.essayer(place, rapport);
    }

    fn recevoir_morceau(&mut self, n: usize, contenu: &[u8], rapport: &mut dyn FnMut(Signal)) {
        let e = empreinte(n, contenu);
        let compteur = self.compteur;
        // Déjà en réserve : on le rafraîchit, rien de nouveau ne peut se compléter.
        if let Some(m) = self
            .reserve
            .iter_mut()
            .flatten()
            .find(|m| usize::from(m.n) == n && m.empreinte == e)
        {
            m.vu = compteur;
            return;
        }
        // Une place libre, sinon celle d'un morceau qu'aucune tête n'attend (le plus anciennement
        // vu) ; s'il n'y en a pas, le plus anciennement vu de tous.
        let place = match self.reserve.iter().position(Option::is_none) {
            Some(p) => p,
            None => (0..RESERVE)
                .min_by_key(|&i| self.reserve[i].map_or((false, 0), |m| (self.attendu(&m), m.vu)))
                .unwrap_or(0),
        };
        let mut octets = [0u8; TAILLE_FRAGMENT];
        octets[..contenu.len()].copy_from_slice(contenu);
        self.reserve[place] = Some(Morceau {
            n: n as u8,
            longueur: contenu.len() as u8,
            empreinte: e,
            octets,
            vu: compteur,
        });
        // Les têtes qui attendaient ce morceau sont peut-être complètes.
        for i in 0..TETES {
            if self.tetes[i].is_some_and(|t| t.empreintes[n - 1] == e) {
                self.essayer(i, rapport);
                if self.verifie.is_some() {
                    return;
                }
            }
        }
    }

    /// Le morceau n° `k` (1 à 17) d'empreinte `e`, s'il est en réserve.
    fn trouver(&self, k: usize, e: &[u8; TAILLE_EMPREINTE]) -> Option<&Morceau> {
        self.reserve
            .iter()
            .flatten()
            .find(|m| usize::from(m.n) == k && m.empreinte == *e)
    }

    /// Vrai si une tête candidate annonce l'empreinte du morceau `m`.
    fn attendu(&self, m: &Morceau) -> bool {
        self.tetes
            .iter()
            .flatten()
            .any(|t| t.empreintes[usize::from(m.n) - 1] == m.empreinte)
    }

    /// Nombre de morceaux de la tête `t` présents dans la réserve.
    fn correspondances(&self, t: &Tete) -> usize {
        (1..=FRAGMENTS_DONNEES)
            .filter(|&k| self.trouver(k, &t.empreintes[k - 1]).is_some())
            .count()
    }

    /// Si la tête `i` est complète : recolle l'ancrage et vérifie sa signature. La tête est
    /// retirée dans les deux cas (un échec ne coûte qu'elle).
    fn essayer(&mut self, i: usize, rapport: &mut dyn FnMut(Signal)) {
        let Some(t) = self.tetes[i] else { return };
        let mut ancrage = [0u8; TAILLE_ANCRAGE];
        for k in 1..=FRAGMENTS_DONNEES {
            let Some(m) = self.trouver(k, &t.empreintes[k - 1]) else {
                return; // il en manque encore
            };
            let debut = (k - 1) * TAILLE_FRAGMENT;
            let longueur = usize::from(m.longueur);
            ancrage[debut..debut + longueur].copy_from_slice(&m.octets[..longueur]);
        }
        self.tetes[i] = None;
        match verifier_ancrage(&ancrage, &self.cle) {
            Ok(ancrage) => {
                self.installer(ancrage);
                // La réserve ne sert plus : on la vide (et les têtes avec).
                self.reserve = [None; RESERVE];
                self.tetes = [None; TETES];
                rapport(Signal::AncrageComplet);
            }
            Err(e) => rapport(Signal::AncrageRefuse(e)),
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

/// Vérifie la signature ML-DSA d'un ancrage complet (paramètres puis signature).
fn verifier_ancrage(
    ancrage: &[u8; TAILLE_ANCRAGE],
    cle: &CleDeVerification,
) -> Result<AncrageVerifie, ErreurAncrage> {
    let (parametres, signature) = ancrage.split_at(TAILLE_PARAMETRES);
    match signature_depuis_octets(signature) {
        Some(s) => verifier(parametres, &s, cle),
        None => Err(ErreurAncrage::SignatureInvalide),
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

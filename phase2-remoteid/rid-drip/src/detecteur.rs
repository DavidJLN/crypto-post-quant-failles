//! Côté sol : le détecteur DRIP du banc, pour UN drone.
//!
//! Il ne connaît à l'avance que la clé publique de l'autorité (HDA). Un Link signé par elle lui
//! donne la clé et le DET du drone ; ensuite, chaque paquet de position est vérifié **dès sa
//! réception** (signature Ed25519 du Wrapper étendu), sans attente de clé comme avec TESLA.
//!
//! Contrôles d'un paquet de position, dans cet ordre :
//! 1. la signature, avec la clé du Link (`Rejete(Signature)`) ;
//! 2. le DET du Wrapper, qui doit être celui du Link (`AutreIdentifiant`) ;
//! 3. la période de validité VNB à VNA, élargie de la tolérance d'horloge (`Rejete(HorsFenetre)`).
//!
//! **Rejeu** : un paquet rejoué pendant sa période de validité passe tous les contrôles. C'est
//! la limite assumée de DRIP (RFC 9575, §9.1) : il compte sur l'observateur pour comparer la
//! position annoncée à ce qu'il voit.
//!
//! Simplification : sans Link, un paquet de position est signalé `SansCle` et oublié ; la RFC
//! recommande de le garder pour le vérifier plus tard (§3.1.1).

use ed25519_dalek::VerifyingKey;
use rid_trames::auth::{PageAuth, Reassembleur};
use rid_trames::message::{BasicId, Message, Position, TypeMessage, type_de};
use rid_trames::pack::Pack;

use crate::{
    ErreurDrip, SAM_LINK, SAM_WRAPPER, TAILLE_DET, TYPE_AUTH_SAM, decoder_link, verifier_wrapper,
};

/// Pourquoi un paquet de position est refusé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RaisonDrip {
    /// La signature ne correspond pas (message modifié, ou signé par un autre).
    Signature,
    /// Hors de la période de validité (rejeu tardif, ou horloges trop écartées).
    HorsFenetre,
    /// Charge DRIP illisible.
    Format,
}

/// Ce que le détecteur signale.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignalDrip {
    /// Un Link de l'autorité, vérifié : la clé du drone est connue.
    LinkVerifie,
    /// Un Link refusé.
    LinkRefuse(ErreurDrip),
    /// Un Link correctement signé, mais hors de sa période de validité.
    LinkHorsFenetre,
    /// Un paquet de position avant tout Link : impossible à vérifier.
    SansCle,
    /// Un paquet sans authentification DRIP : ce qu'il dit n'est garanti par rien.
    NonAuthentifie {
        /// Son Basic ID, s'il y en a un.
        basic_id: Option<BasicId>,
        /// Sa Location, s'il y en a une.
        position: Option<Position>,
    },
    /// Un Wrapper correctement signé, mais pour un autre DET que celui du Link.
    AutreIdentifiant {
        /// Le Basic ID du paquet, s'il y en a un.
        basic_id: Option<BasicId>,
    },
    /// Cette position vient bien du drone du Link, n'a pas été modifiée, et sa signature est
    /// dans sa période de validité.
    Authentifie {
        /// Son Basic ID.
        basic_id: BasicId,
        /// Sa Location.
        position: Position,
    },
    /// Paquet de position refusé.
    Rejete(RaisonDrip),
    /// Paquet illisible.
    Malforme,
}

/// Le détecteur DRIP.
pub struct DetecteurDrip {
    cle_autorite: VerifyingKey,
    tolerance_s: u32,
    drone: Option<(VerifyingKey, [u8; TAILLE_DET])>,
}

impl DetecteurDrip {
    /// Un détecteur qui fait confiance à l'autorité `cle_autorite`. `tolerance_s` : écart
    /// d'horloge admis autour de chaque période de validité.
    pub fn nouveau(cle_autorite: VerifyingKey, tolerance_s: u32) -> Self {
        Self {
            cle_autorite,
            tolerance_s,
            drone: None,
        }
    }

    /// Vrai une fois un Link vérifié.
    pub fn cle_recue(&self) -> bool {
        self.drone.is_some()
    }

    fn dans_la_periode(&self, vnb: u32, vna: u32, maintenant_s: u32) -> bool {
        (vnb.saturating_sub(self.tolerance_s)..=vna.saturating_add(self.tolerance_s))
            .contains(&maintenant_s)
    }

    /// Traite un paquet reçu à `maintenant_s` (secondes depuis 2019, comme F3411).
    pub fn traiter(
        &mut self,
        maintenant_s: u32,
        octets: &[u8],
        rapport: &mut dyn FnMut(SignalDrip),
    ) {
        let Ok(pack) = Pack::decoder(octets) else {
            return rapport(SignalDrip::Malforme);
        };
        let mut basic_id = None;
        let mut position = None;
        let mut autres = [[0u8; 25]; 9];
        let mut n_autres = 0;
        let mut reassembleur = Reassembleur::new();
        let mut pages = false;
        let mut charge = None;
        for m in pack.iter() {
            match type_de(m[0]) {
                Some(TypeMessage::Authentification) => {
                    pages = true;
                    let Ok(page) = PageAuth::decoder(m) else {
                        return rapport(SignalDrip::Malforme);
                    };
                    if let Some(c) = reassembleur.ajouter(&page) {
                        charge = Some(c);
                    }
                    continue;
                }
                Some(TypeMessage::BasicId) => {
                    basic_id = basic_id.or(BasicId::decoder(m).ok());
                }
                Some(TypeMessage::Position) => position = Position::decoder(m).ok(),
                _ => {}
            }
            autres[n_autres] = *m;
            n_autres += 1;
        }
        if pages && charge.is_none() {
            return rapport(SignalDrip::Malforme);
        }
        let charge = match charge {
            Some(c) if c.type_auth == TYPE_AUTH_SAM && !c.octets().is_empty() => c,
            _ => return rapport(SignalDrip::NonAuthentifie { basic_id, position }),
        };
        match charge.octets()[0] {
            SAM_LINK => self.link(maintenant_s, charge.octets(), rapport),
            SAM_WRAPPER => {
                let signal = self.wrapper(
                    maintenant_s,
                    charge.octets(),
                    &autres[..n_autres],
                    basic_id,
                    position,
                );
                rapport(signal)
            }
            _ => rapport(SignalDrip::Rejete(RaisonDrip::Format)),
        }
    }

    fn link(&mut self, maintenant_s: u32, charge: &[u8], rapport: &mut dyn FnMut(SignalDrip)) {
        let link = match decoder_link(charge) {
            Ok(l) => l,
            Err(e) => return rapport(SignalDrip::LinkRefuse(e)),
        };
        if let Err(e) = link.verifier(&self.cle_autorite) {
            return rapport(SignalDrip::LinkRefuse(e));
        }
        if !self.dans_la_periode(link.vnb, link.vna, maintenant_s) {
            return rapport(SignalDrip::LinkHorsFenetre);
        }
        match link.cle_enfant() {
            Ok(cle) => {
                self.drone = Some((cle, link.det_enfant));
                rapport(SignalDrip::LinkVerifie)
            }
            Err(e) => rapport(SignalDrip::LinkRefuse(e)),
        }
    }

    fn wrapper(
        &self,
        maintenant_s: u32,
        charge: &[u8],
        paquet: &[Message],
        basic_id: Option<BasicId>,
        position: Option<Position>,
    ) -> SignalDrip {
        let Some((cle, det)) = &self.drone else {
            return SignalDrip::SansCle;
        };
        let preuve = match verifier_wrapper(cle, charge, paquet) {
            Ok(p) => p,
            Err(ErreurDrip::Signature) => return SignalDrip::Rejete(RaisonDrip::Signature),
            Err(_) => return SignalDrip::Rejete(RaisonDrip::Format),
        };
        if preuve.det != *det {
            return SignalDrip::AutreIdentifiant { basic_id };
        }
        if !self.dans_la_periode(preuve.vnb, preuve.vna, maintenant_s) {
            return SignalDrip::Rejete(RaisonDrip::HorsFenetre);
        }
        match (basic_id, position) {
            (Some(basic_id), Some(position)) => SignalDrip::Authentifie { basic_id, position },
            _ => SignalDrip::Malforme,
        }
    }
}

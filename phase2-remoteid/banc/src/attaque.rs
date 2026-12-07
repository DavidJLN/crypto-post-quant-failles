//! Les attaques actives : rejouer des trames entendues, ou les falsifier.

use std::collections::{HashSet, VecDeque};

use rid_trames::message::TAILLE_MESSAGE;
use rid_trames::message::{Position, TypeMessage, type_de};
use rid_trames::pack::{ENTETE_PACK, Pack};

/// Déplace le drone dans un paquet : ajoute `decalage` (en 1e-7 degré) à la latitude de sa
/// Location. Tout le reste, étiquette comprise, est recopié tel quel. `None` si le paquet est
/// illisible ou sans Location.
pub fn falsifier(paquet: &[u8], decalage: i32) -> Option<Vec<u8>> {
    let pack = Pack::decoder(paquet).ok()?;
    let k = pack
        .iter()
        .position(|m| type_de(m[0]) == Some(TypeMessage::Position))?;
    let mut position = Position::decoder(pack.iter().nth(k)?).ok()?;
    position.latitude = position.latitude.wrapping_add(decalage);
    let mut faux = paquet.to_vec();
    let debut = ENTETE_PACK + k * TAILLE_MESSAGE;
    faux[debut..debut + TAILLE_MESSAGE].copy_from_slice(&position.encoder());
    Some(faux)
}

/// Un faux ancrage : 2 477 octets pseudo-aléatoires (SplitMix64, reproductibles). Ses fragments
/// ont le bon format, donc le détecteur les range comme les vrais : c'est le déni de service
/// par faux fragments (voir `rid_auth::detecteur`, « limite connue »).
pub fn faux_ancrage(graine: u64) -> [u8; rid_auth::TAILLE_ANCRAGE] {
    let mut etat = graine;
    let mut octets = [0u8; rid_auth::TAILLE_ANCRAGE];
    for morceau in octets.chunks_mut(8) {
        etat = etat.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = etat;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        morceau.copy_from_slice(&z.to_le_bytes()[..morceau.len()]);
    }
    octets
}

/// Rejoue chaque trame entendue, une seule fois, `retard_ms` plus tard.
#[derive(Debug)]
pub struct Rejoueur {
    retard_ms: u64,
    file: VecDeque<(u64, Vec<u8>)>,
    vues: HashSet<Vec<u8>>,
}

impl Rejoueur {
    /// Un rejoueur au retard donné.
    pub fn nouveau(retard_ms: u64) -> Self {
        Self {
            retard_ms,
            file: VecDeque::new(),
            vues: HashSet::new(),
        }
    }

    /// Une trame entendue à l'instant `t_ms`. Une trame déjà vue (en particulier notre propre
    /// rejeu, entendu par notre radio) est ignorée : sinon on rejouerait en boucle.
    pub fn ajouter(&mut self, t_ms: u64, trame: Vec<u8>) {
        if self.vues.insert(trame.clone()) {
            self.file.push_back((t_ms + self.retard_ms, trame));
        }
    }

    /// Les trames à rejouer à l'instant `t_ms`, dans l'ordre où elles ont été entendues.
    pub fn dues(&mut self, t_ms: u64) -> Vec<Vec<u8>> {
        let mut dues = Vec::new();
        while self
            .file
            .front()
            .is_some_and(|(echeance, _)| *echeance <= t_ms)
        {
            dues.extend(self.file.pop_front().map(|(_, trame)| trame));
        }
        dues
    }
}

//! Le bilan du détecteur : combien de chaque signal, pour chaque adresse source.
//!
//! L'adresse MAC source n'est **pas** authentifiée (n'importe qui choisit la sienne) : elle ne
//! sert ici qu'à ventiler les comptes, parce que sur le banc chaque programme garde l'adresse de
//! sa radio. C'est la « vérité terrain » de l'expérience, pas une information de sécurité.

use std::collections::BTreeMap;
use std::fmt::Write;

use rid_auth::detecteur::Signal;
use rid_drip::detecteur::{RaisonDrip, SignalDrip};
use tesla_rid::recepteur::Raison;

/// Une adresse MAC.
pub type Adresse = [u8; 6];

/// L'adresse en origine opaque pour le détecteur (6 octets dans un u64), et retour.
pub fn origine(a: &Adresse) -> u64 {
    let mut o = [0u8; 8];
    o[2..].copy_from_slice(a);
    u64::from_be_bytes(o)
}

/// Inverse de [`origine`].
pub fn adresse(origine: u64) -> Adresse {
    let o = origine.to_be_bytes();
    [o[2], o[3], o[4], o[5], o[6], o[7]]
}

/// Le nom d'un signal dans le bilan.
pub fn nom(signal: &Signal) -> String {
    match signal {
        Signal::AncrageComplet => "ancrage_complet".into(),
        Signal::AncrageRefuse(e) => format!("ancrage_refuse_{e:?}").to_lowercase(),
        Signal::BlocAvantAncrage { .. } => "bloc_avant_ancrage".into(),
        Signal::NonAuthentifie { .. } => "non_authentifie".into(),
        Signal::AutreIdentifiant { .. } => "autre_identifiant".into(),
        Signal::Authentifie { .. } => "authentifie".into(),
        Signal::Rejete { raison, .. } => format!("rejete_{}", nom_raison(*raison)),
        Signal::AlarmeHorloge { .. } => "alarme_horloge".into(),
        Signal::Malforme => "malforme".into(),
    }
}

/// Le nom d'un signal DRIP dans le bilan (les noms communs avec TESLA sont les mêmes).
pub fn nom_drip(signal: &SignalDrip) -> String {
    match signal {
        SignalDrip::LinkVerifie => "link_verifie".into(),
        SignalDrip::LinkRefuse(e) => format!("link_refuse_{e:?}").to_lowercase(),
        SignalDrip::LinkHorsFenetre => "link_hors_fenetre".into(),
        SignalDrip::SansCle => "sans_cle".into(),
        SignalDrip::NonAuthentifie { .. } => "non_authentifie".into(),
        SignalDrip::AutreIdentifiant { .. } => "autre_identifiant".into(),
        SignalDrip::Authentifie { .. } => "authentifie".into(),
        SignalDrip::Rejete(r) => match r {
            RaisonDrip::Signature => "rejete_signature".into(),
            RaisonDrip::HorsFenetre => "rejete_hors_fenetre".into(),
            RaisonDrip::Format => "rejete_format".into(),
        },
        SignalDrip::Malforme => "malforme".into(),
    }
}

fn nom_raison(r: Raison) -> &'static str {
    match r {
        Raison::HorsChaine => "hors_chaine",
        Raison::Prematuree => "prematuree",
        Raison::TropTard => "trop_tard",
        Raison::MessageTropLong => "message_trop_long",
        Raison::MemoirePleine => "memoire_pleine",
        Raison::CleInvalide => "cle_invalide",
        Raison::EtiquetteInvalide => "etiquette_invalide",
        Raison::HorlogeSuspecte => "horloge_suspecte",
    }
}

/// L'adresse en texte, `02:00:00:00:00:00`.
pub fn adresse_texte(a: &Adresse) -> String {
    a.iter()
        .map(|o| format!("{o:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Les comptes, et deux instants clés.
#[derive(Debug, Default)]
pub struct Bilan {
    debut_ms: u64,
    comptes: BTreeMap<Adresse, BTreeMap<String, u64>>,
    ancrage_ms: Option<u64>,
    premiere_authentification_ms: Option<u64>,
}

impl Bilan {
    /// Un bilan qui compte les délais à partir de `debut_ms` (début de l'écoute).
    pub fn nouveau(debut_ms: u64) -> Self {
        Self {
            debut_ms,
            ..Self::default()
        }
    }

    /// Note un signal reçu à `t_ms` d'une trame venue de `source`.
    pub fn noter(&mut self, t_ms: u64, source: Adresse, signal: &Signal) {
        *self
            .comptes
            .entry(source)
            .or_default()
            .entry(nom(signal))
            .or_default() += 1;
        match signal {
            Signal::AncrageComplet => {
                self.ancrage_ms.get_or_insert(t_ms);
            }
            Signal::Authentifie { .. } => {
                self.premiere_authentification_ms.get_or_insert(t_ms);
            }
            _ => {}
        }
    }

    /// Note un signal DRIP. Le Link vérifié tient lieu d'ancrage : c'est l'instant où le
    /// détecteur peut commencer à vérifier.
    pub fn noter_drip(&mut self, t_ms: u64, source: Adresse, signal: &SignalDrip) {
        *self
            .comptes
            .entry(source)
            .or_default()
            .entry(nom_drip(signal))
            .or_default() += 1;
        match signal {
            SignalDrip::LinkVerifie => {
                self.ancrage_ms.get_or_insert(t_ms);
            }
            SignalDrip::Authentifie { .. } => {
                self.premiere_authentification_ms.get_or_insert(t_ms);
            }
            _ => {}
        }
    }

    /// Nombre de signaux `nom` venus de `source`.
    pub fn compte(&self, source: Adresse, nom: &str) -> u64 {
        self.comptes
            .get(&source)
            .and_then(|c| c.get(nom))
            .copied()
            .unwrap_or(0)
    }

    /// Délai entre le début de l'écoute et l'ancrage vérifié.
    pub fn ancrage_apres_ms(&self) -> Option<u64> {
        self.ancrage_ms.map(|t| t - self.debut_ms)
    }

    /// Délai entre le début de l'écoute et la première position authentifiée.
    pub fn premiere_authentification_apres_ms(&self) -> Option<u64> {
        self.premiere_authentification_ms.map(|t| t - self.debut_ms)
    }

    /// Le bilan en texte, une ligne par (source, signal).
    pub fn texte(&self) -> String {
        let mut t = String::new();
        let ms = |d: Option<u64>| d.map_or("jamais".to_string(), |d| format!("{d} ms"));
        let _ = writeln!(
            t,
            "ancrage vérifié après        : {}",
            ms(self.ancrage_apres_ms())
        );
        let _ = writeln!(
            t,
            "1re position authentifiée après : {}",
            ms(self.premiere_authentification_apres_ms())
        );
        for (source, comptes) in &self.comptes {
            for (nom, n) in comptes {
                let _ = writeln!(t, "{}  {nom:<32} {n}", adresse_texte(source));
            }
        }
        t
    }
}

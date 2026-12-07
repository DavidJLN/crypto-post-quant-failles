//! Le récepteur : ce que fait le détecteur au sol à chaque bloc reçu.
//!
//! Pour chaque bloc (intervalle i, étiquette, clé révélée K_(i-d)) et son message :
//!
//! 1. **Dans la chaîne ?** i doit être entre 1 et N + d. Sinon : `HorsChaine`.
//! 2. **Pas en avance ?** Le récepteur calcule x, le plus grand intervalle où le drone peut se
//!    trouver « maintenant » (son horloge + la borne d'écart d'horloge, RFC 4082 §3.5). Le vrai
//!    drone ne peut pas envoyer un bloc d'un intervalle futur : si i > x, `Prematuree`, et on
//!    jette TOUT, clé comprise. C'est aussi une protection contre le déni de service : sans
//!    elle, une clé annoncée comme K_1000000 forcerait un million de hachages.
//! 3. **Condition de sécurité** (le cœur de TESLA) : le bloc n'est sûr que si x < i + d,
//!    c'est-à-dire si K_i ne peut pas encore avoir été révélée. Sinon, n'importe qui
//!    connaissant K_i aurait pu fabriquer l'étiquette : `TropTard`, le message est jeté.
//! 4. Si le bloc est sûr, le message est mis **en attente** (mémoire de taille fixe).
//! 5. **Clé révélée** : si elle est plus récente que la dernière clé connue K_v, on vérifie
//!    qu'elle se hache bien jusqu'à K_v. Si oui, on la retient, et tous les messages en attente
//!    dont la clé est désormais connue sont vérifiés : `Authentifie` ou `EtiquetteInvalide`.
//!    Une clé révélée n'a pas besoin d'être protégée : elle s'authentifie elle-même par la
//!    chaîne. On l'utilise donc même si le message du bloc était `TropTard`.
//!
//! **Hypothèse critique** : l'horloge du récepteur ne retarde pas de plus que la borne annoncée.
//! Si elle retarde davantage (leurrage GPS, horloge déréglée), un attaquant peut faire accepter
//! des messages forgés avec des clés déjà publiques. Voir le test `horloge_en_retard_le_rejeu_passe`.
//!
//! **Alarme d'horloge** : à l'étape 2, si un bloc « en avance » porte une clé qui se relie à la
//! chaîne, il vient forcément du vrai drone (personne d'autre ne connaît cette clé). Le drone est
//! donc réellement dans un intervalle que notre horloge croit futur : elle RETARDE plus que la
//! borne. C'est une preuve, pas un soupçon : un attaquant ne peut pas la fabriquer. Le récepteur
//! lève alors l'alarme (`AlarmeHorloge`), jette tous les messages en attente (ils ont pu être
//! forgés) et refuse tout (`HorlogeSuspecte`) : il faut resynchroniser l'horloge et recommencer.
//! Pour ne pas rouvrir le déni de service de l'étape 2, on ne vérifie la clé que si elle est à
//! au plus `LIMITE_CLE_EN_AVANCE` crans de la dernière clé connue.

use crate::ancrage::{AncrageVerifie, Parametres};
use crate::chaine::{Cle, cle_de_mac, deduire, relie};
use crate::etiquette::{Etiquette, verifier};
use crate::format::Bloc;

/// Taille maximale d'un message mis en attente (un paquet de 4 messages F3411 = 100 octets).
pub const TAILLE_MAX_MESSAGE: usize = 128;

/// Au plus ce nombre de hachages pour vérifier la clé d'un bloc en avance (alarme d'horloge).
pub const LIMITE_CLE_EN_AVANCE: u32 = 16;

/// Pourquoi un message ou une clé est rejeté.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Raison {
    /// Intervalle 0 ou au-delà de N + d.
    HorsChaine,
    /// Intervalle plus récent que ce que l'horloge du récepteur permet.
    Prematuree,
    /// Arrivé après que sa clé a pu être révélée : quelqu'un a pu le forger.
    TropTard,
    /// Message plus long que `TAILLE_MAX_MESSAGE`.
    MessageTropLong,
    /// Plus de place en attente (un attaquant inonde peut-être le récepteur).
    MemoirePleine,
    /// La clé révélée ne se relie pas à la chaîne.
    CleInvalide,
    /// L'étiquette ne correspond pas au message : message modifié ou forgé.
    EtiquetteInvalide,
    /// L'alarme d'horloge est levée : plus rien n'est accepté (et l'attente a été vidée).
    HorlogeSuspecte,
}

/// Ce que le récepteur signale.
///
/// Chaque événement porte l'**origine** du message ou de la trame concernés : la valeur opaque
/// donnée à [`Recepteur::recevoir`] (par exemple l'adresse de la radio qui l'a émis). Pour un
/// message mis en attente, c'est l'origine de la trame qui le PORTAIT, pas celle de la trame qui
/// révèle sa clé et déclenche sa vérification : sans cela, un rejeu ou une falsification serait
/// attribué au drone dont la clé révélée a servi.
#[derive(Debug)]
pub enum Evenement<'a> {
    /// Ce message vient bien du drone de l'ancrage, et n'a pas été modifié.
    Authentifie {
        intervalle: u32,
        message: &'a [u8],
        origine: u64,
    },
    /// Rejet. Pour `CleInvalide`, `intervalle` est l'indice de la clé (i - d).
    Rejete {
        intervalle: u32,
        raison: Raison,
        origine: u64,
    },
    /// Le bloc `intervalle`, arrivé « en avance », porte une vraie clé de la chaîne : l'horloge
    /// locale retarde plus que la borne annoncée. Signalé une seule fois.
    AlarmeHorloge { intervalle: u32, origine: u64 },
}

/// Un message en attente de sa clé.
#[derive(Clone, Copy)]
struct EnAttente {
    intervalle: u32,
    etiquette: Etiquette,
    longueur: usize,
    octets: [u8; TAILLE_MAX_MESSAGE],
    origine: u64,
}

/// Le récepteur, avec `CAPACITE` places pour les messages en attente.
///
/// Sans allocation : la mémoire est réservée une fois pour toutes. Avec d = 2 et un message par
/// intervalle, 2 ou 3 places suffisent pour UN drone ; prévoir large pour encaisser les pertes.
pub struct Recepteur<const CAPACITE: usize> {
    parametres: Parametres,
    ecart_horloge_max_ms: u64,
    indice_connu: u32,
    cle_connue: Cle,
    attente: [Option<EnAttente>; CAPACITE],
    alarme: bool,
}

impl<const CAPACITE: usize> Recepteur<CAPACITE> {
    /// Démarre la vérification à partir d'un ancrage VÉRIFIÉ.
    ///
    /// `ecart_horloge_max_ms` : de combien, au plus, l'horloge du récepteur peut retarder sur
    /// celle du drone. Avec une heure GNSS, quelques millisecondes ; avec NTP, quelques dizaines.
    pub fn nouveau(ancrage: AncrageVerifie, ecart_horloge_max_ms: u64) -> Self {
        let parametres = *ancrage.parametres();
        Self {
            parametres,
            ecart_horloge_max_ms,
            indice_connu: 0,
            cle_connue: parametres.engagement,
            attente: [None; CAPACITE],
            alarme: false,
        }
    }

    /// Nombre de messages en attente de leur clé.
    pub fn en_attente(&self) -> usize {
        self.attente.iter().filter(|e| e.is_some()).count()
    }

    /// Vrai si l'alarme d'horloge a été levée (le récepteur refuse alors tout).
    pub fn alarme(&self) -> bool {
        self.alarme
    }

    /// Indice v de la clé la plus récente déjà vérifiée (0 au départ : K_0, de l'ancrage).
    pub fn derniere_cle_connue(&self) -> u32 {
        self.indice_connu
    }

    /// x : le plus grand intervalle où le drone peut se trouver à l'instant `maintenant_ms`
    /// (heure locale), compte tenu du retard possible de l'horloge locale.
    fn intervalle_max_emetteur(&self, maintenant_ms: u64) -> u64 {
        let au_plus_tard = maintenant_ms.saturating_add(self.ecart_horloge_max_ms);
        match au_plus_tard.checked_sub(self.parametres.debut_ms) {
            Some(ecoule) => ecoule / self.parametres.duree_intervalle_ms as u64,
            None => 0, // le vol n'a pas commencé
        }
    }

    /// Traite un bloc reçu à l'instant `maintenant_ms` avec son `message`, venu de `origine`
    /// (valeur opaque, rendue dans les événements : voir [`Evenement`]), et signale ce qui se
    /// passe par `rapport` (appelé zéro, une ou plusieurs fois).
    pub fn recevoir(
        &mut self,
        maintenant_ms: u64,
        bloc: &Bloc,
        message: &[u8],
        origine: u64,
        rapport: &mut dyn FnMut(Evenement<'_>),
    ) {
        let i = bloc.intervalle;
        let n = self.parametres.longueur as u64;
        let d = self.parametres.delai as u64;
        let rejet = |raison| Evenement::Rejete {
            intervalle: i,
            raison,
            origine,
        };

        // 0. Alarme levée : on ne fait plus confiance à notre horloge, donc à rien.
        if self.alarme {
            rapport(rejet(Raison::HorlogeSuspecte));
            return;
        }

        // 1. Dans la chaîne ?
        if i == 0 || i as u64 > n + d {
            rapport(rejet(Raison::HorsChaine));
            return;
        }

        // 2. Pas en avance ?
        let x = self.intervalle_max_emetteur(maintenant_ms);
        if i as u64 > x {
            rapport(rejet(Raison::Prematuree));
            self.controler_horloge(bloc, origine, rapport);
            return;
        }

        // 3. Condition de sécurité, puis 4. mise en attente.
        if x >= i as u64 + d {
            rapport(rejet(Raison::TropTard));
        } else if i as u64 <= n {
            self.mettre_en_attente(i, &bloc.etiquette, message, origine, rapport);
        }
        // (Au-delà de N, le bloc ne porte qu'une clé : pas de message à garder.)

        // 5. Clé révélée K_(i-d).
        let j = i.saturating_sub(self.parametres.delai);
        if j > self.indice_connu {
            if relie(&bloc.cle_revelee, j, &self.cle_connue, self.indice_connu) {
                self.cle_connue = bloc.cle_revelee;
                self.indice_connu = j;
                self.verifier_en_attente(rapport);
            } else {
                rapport(Evenement::Rejete {
                    intervalle: j,
                    raison: Raison::CleInvalide,
                    origine,
                });
            }
        }
    }

    /// Bloc en avance : sa clé est-elle une vraie clé de la chaîne ? Si oui, alarme.
    fn controler_horloge(
        &mut self,
        bloc: &Bloc,
        origine: u64,
        rapport: &mut dyn FnMut(Evenement<'_>),
    ) {
        let j = bloc.intervalle.saturating_sub(self.parametres.delai);
        let v = self.indice_connu;
        let proche = j > v && j - v <= LIMITE_CLE_EN_AVANCE;
        if !proche || !relie(&bloc.cle_revelee, j, &self.cle_connue, v) {
            return; // clé fausse ou trop lointaine : simple rejet, sans conséquence
        }
        self.alarme = true;
        rapport(Evenement::AlarmeHorloge {
            intervalle: bloc.intervalle,
            origine,
        });
        // Les messages en attente ont été acceptés avec une horloge fausse : on les jette.
        for place in self.attente.iter_mut() {
            if let Some(e) = place.take() {
                rapport(Evenement::Rejete {
                    intervalle: e.intervalle,
                    raison: Raison::HorlogeSuspecte,
                    origine: e.origine,
                });
            }
        }
    }

    fn mettre_en_attente(
        &mut self,
        i: u32,
        etiquette: &Etiquette,
        message: &[u8],
        origine: u64,
        rapport: &mut dyn FnMut(Evenement<'_>),
    ) {
        if message.len() > TAILLE_MAX_MESSAGE {
            rapport(Evenement::Rejete {
                intervalle: i,
                raison: Raison::MessageTropLong,
                origine,
            });
            return;
        }
        match self.attente.iter_mut().find(|place| place.is_none()) {
            Some(place) => {
                let mut octets = [0u8; TAILLE_MAX_MESSAGE];
                octets[..message.len()].copy_from_slice(message);
                *place = Some(EnAttente {
                    intervalle: i,
                    etiquette: *etiquette,
                    longueur: message.len(),
                    octets,
                    origine,
                });
            }
            None => rapport(Evenement::Rejete {
                intervalle: i,
                raison: Raison::MemoirePleine,
                origine,
            }),
        }
    }

    /// Vérifie tous les messages en attente dont la clé est maintenant connue.
    fn verifier_en_attente(&mut self, rapport: &mut dyn FnMut(Evenement<'_>)) {
        let v = self.indice_connu;
        for place in self.attente.iter_mut() {
            // On ne s'occupe que des messages des intervalles ≤ v.
            let Some(e) = place.filter(|e| e.intervalle <= v) else {
                continue;
            };
            *place = None; // vérifié ou rejeté, il quitte la file dans les deux cas
            let cle_mac = cle_de_mac(&deduire(&self.cle_connue, v, e.intervalle));
            let message = &e.octets[..e.longueur];
            if verifier(&cle_mac, e.intervalle, message, &e.etiquette) {
                rapport(Evenement::Authentifie {
                    intervalle: e.intervalle,
                    message,
                    origine: e.origine,
                });
            } else {
                rapport(Evenement::Rejete {
                    intervalle: e.intervalle,
                    raison: Raison::EtiquetteInvalide,
                    origine: e.origine,
                });
            }
        }
    }
}

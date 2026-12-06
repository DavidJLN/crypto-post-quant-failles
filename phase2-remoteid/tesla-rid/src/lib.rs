//! # tesla-rid : authentifier le Remote ID des drones, de façon résistante au quantique
//!
//! Phase 2 du projet (voir le README, §9, et `phase2-remoteid/RESULTATS-2.1.md`).
//!
//! ## L'idée
//!
//! Un drone diffuse sa position environ une fois par seconde. Signer chaque message avec une
//! signature post-quantique est impossible : une signature ML-DSA fait 2 420 octets, un message
//! d'authentification Remote ID au plus 255. On utilise donc **TESLA** (RFC 4082) :
//!
//! 1. **Avant le vol**, le drone fabrique une chaîne de clés K_N → … → K_1 → K_0, où chaque clé
//!    est le haché de la suivante ([`chaine`]). Il signe UNE fois, en ML-DSA, les paramètres du
//!    vol et le bout de la chaîne K_0 ([`ancrage`]).
//! 2. **Pendant le vol**, à l'intervalle i, il joint à ses messages un MAC calculé avec une clé
//!    dérivée de K_i ([`etiquette`]), et révèle la clé K_(i-d), devenue sans danger
//!    ([`format`], [`emetteur`]).
//! 3. **Le récepteur** garde les messages de côté, vérifie qu'ils sont arrivés AVANT que leur
//!    clé ait pu être révélée, puis les authentifie quand la clé arrive ([`recepteur`]).
//!
//! Seules des fonctions de hachage interviennent après l'ancrage : tout résiste au quantique.
//!
//! ## Contraintes
//!
//! `no_std` et aucune allocation : la bibliothèque doit pouvoir tourner sur le microcontrôleur
//! du drone (ESP32-C5) et sur celui d'un détecteur. Les secrets (clés, étiquettes) sont comparés
//! en temps constant (crate `subtle`), jamais avec `==`.
#![no_std]

pub mod ancrage;
pub mod chaine;
pub mod emetteur;
pub mod etiquette;
pub mod format;
pub mod recepteur;

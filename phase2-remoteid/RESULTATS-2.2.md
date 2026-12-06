# Étape 2.2 : la bibliothèque `tesla-rid`

Étape commencée le 6 décembre 2026. **Fait** : la bibliothèque et ses 47 tests, écrits avant le
code (les 5 fichiers de tests ont d'abord échoué à la compilation, faute de modules, avant
l'implémentation). **Reste** : le simulateur sur PC, et la preuve de compilation pour RISC-V.

## Ce que contient la bibliothèque

| Module | Rôle |
|---|---|
| `chaine` | chaîne de clés K_N → … → K_0 ; F et F' = HMAC-SHA-256 tronqué à 16 octets (messages 0x00 et 0x01, comme f_k(0) et f'_k(1) dans la RFC 4082) ; vérification qu'une clé révélée se relie à la dernière clé connue |
| `etiquette` | MAC des messages : HMAC-SHA-256(K'_i, i ‖ message), tronqué à 10 octets ; comparaison en temps constant |
| `format` | le bloc TESLA de 31 octets (version, intervalle, étiquette, clé révélée) |
| `ancrage` | les paramètres du vol (57 octets) signés en ML-DSA-44, avec un contexte FIPS 204 propre à l'usage |
| `emetteur` | le drone : bloc de l'intervalle i, puis d blocs sans message en fin de vol pour révéler les dernières clés |
| `recepteur` | le détecteur : contrôles, mise en attente (mémoire fixe), vérification à l'arrivée des clés |

Contraintes respectées : `#![no_std]`, aucune allocation, secrets comparés avec `subtle`.

## Choix faits en cours de route

1. **Le numéro d'intervalle est transmis** (4 octets). L'étape 2.1 prévoyait 27 octets en le
   déduisant de l'heure ; mais près d'un changement d'intervalle le récepteur hésiterait. Le
   bloc fait donc **31 octets**, toujours dans 2 pages F3411 (40 octets utiles). Une vérification
   à la compilation (`const _: () = assert!(...)`) garantit qu'il ne débordera pas.
2. **Refus des blocs « en avance »** (`Prematuree`) : si l'intervalle annoncé dépasse ce que permet
   l'horloge du récepteur, le vrai drone ne peut pas l'avoir envoyé. On jette tout, clé comprise.
   Sans ce contrôle, un attaquant pourrait annoncer une clé K_1000000 et forcer un million de
   hachages : ce contrôle borne le travail par bloc au nombre d'intervalles réellement écoulés.
3. **Une clé révélée est utilisée même si son message arrive trop tard** : une clé s'authentifie
   elle-même par la chaîne, elle n'a pas besoin de la condition de sécurité.
4. **`AncrageVerifie` ne peut être fabriqué que par `ancrage::verifier`** (champ privé). Le
   récepteur en exige un : impossible, par construction, de l'initialiser avec un ancrage non
   vérifié.
5. **L'émetteur recalcule K_i à partir de la graine** (N − i hachages) au lieu de stocker la
   chaîne : pas d'allocation, quelques millisecondes pour N = 3600.
6. **Signature ML-DSA déterministe** : pas besoin d'aléa sur le drone pour signer l'ancrage.

## Les tests

| Fichier | Nombre | Ce qu'ils vérifient |
|---|---|---|
| `chaine.rs` | 11 | F et F' contre des valeurs calculées **indépendamment** avec Python (`hmac`, `hashlib`) ; structure de la chaîne ; reliage après pertes ; refus d'une clé fausse, d'un mauvais indice, d'un retour en arrière |
| `etiquette.rs` | 7 | valeur de référence Python ; refus si le message, l'intervalle, la clé ou l'étiquette change |
| `format.rs` | 5 | disposition des octets, aller-retour, taille et version refusées |
| `ancrage.rs` | 7 | signature acceptée ; refus si un paramètre change, si la clé n'est pas la bonne, si les paramètres sont absurdes (d = 1, durée nulle, chaîne vide), si la taille est fausse |
| `protocole.rs` | 17 | de bout en bout : vol nominal, fin de vol, pertes de paquets, et les attaques ci-dessous |

Attaques testées dans `protocole.rs` :

| Attaque | Résultat |
|---|---|
| Message modifié en vol | `EtiquetteInvalide` |
| Rejeu d'un bloc 2 intervalles plus tard | `TropTard` |
| Message forgé avec une clé déjà publiée | `TropTard` |
| Fausse clé révélée | `CleInvalide`, puis la vraie clé suivante rattrape tout |
| Usurpateur avec sa propre chaîne (le cas DroneSim) | jamais authentifié |
| Inondation de faux messages | `MemoirePleine` (8 places) |
| Bloc annoncé dans le futur | `Prematuree`, clé ignorée |
| **Horloge du récepteur en retard de 3 s** | **le message forgé est authentifié** : la limite de TESLA, démontrée volontairement |

Le dernier test ne « réussit » que si l'attaque réussit : il documente l'hypothèse dont dépend
toute la sécurité (l'horloge du récepteur ne retarde pas plus que la borne annoncée).

## Environnement

- Dépendances prises dans le cache local de cargo (réseau coupé depuis WSL ce jour-là) :
  `sha2` 0.11, `hmac` 0.13, `subtle` 2.6, `ml-dsa` =0.1.0-rc.3 (version corrigée de la faille de
  division de la phase 1). À mettre à jour quand le réseau revient.
- `cargo test`, `cargo clippy --all-targets` (aucun avertissement), `cargo fmt` : OK, rustc 1.100.1.

## Reste à faire

- **Compilation pour RISC-V** (`riscv32imac-unknown-none-elf`, la cible de l'ESP32-C5) : aucune
  cible microcontrôleur n'est installée, et `-Zbuild-std` doit télécharger des dépendances. À
  faire dès que le réseau revient (`rustup target add riscv32imac-unknown-none-elf`). C'est le seul
  moyen de prouver qu'aucune dépendance n'utilise la bibliothèque standard en douce.
- **Simulateur** : un programme sur PC qui fait voler un drone pendant N intervalles sur un canal
  radio simulé (pertes aléatoires, gigue, décalage d'horloge), avec un usurpateur et un rejoueur,
  et qui mesure le taux d'authentification, le délai, et le taux de faux messages acceptés.
- **Temps constant sur la cible** : vérifier avec les outils de l'étape 6 (cargo-checkct) que la
  comparaison des étiquettes reste en temps constant une fois compilée pour RISC-V.
- **Lier l'identifiant** : vérifier que les messages authentifiés annoncent bien l'identifiant de
  l'ancrage (à l'étape 2.3, au décodage des messages F3411).

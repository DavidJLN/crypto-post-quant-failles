# Étape 2.2 : la bibliothèque `tesla-rid` et le simulateur

Étape réalisée le 6 décembre 2026, **terminée**. La bibliothèque (47 tests) et le simulateur
(12 tests) ont été écrits tests d'abord : chaque fichier de tests a d'abord échoué à la
compilation, faute de modules, avant l'implémentation. La bibliothèque compile sans bibliothèque
standard pour RISC-V (`riscv32imac-unknown-none-elf`, l'ESP32-C5) et ARM Cortex-M4
(`thumbv7em-none-eabihf`).

**Résultats du simulateur en bref** (vol d'une heure, 3 600 intervalles) : tout message reçu du
vrai drone est authentifié, en 2 s sur un canal parfait et 2,5 s en moyenne avec 30 % de pertes ;
**aucun faux message accepté** tant que l'horloge du récepteur respecte sa borne ; si elle
retarde de 3 s sans le savoir, **3 600 faux messages acceptés**, mais le vrai drone est alors
rejeté à 100 % (`Prematuree`), ce qui rend l'attaque détectable. Détail au dernier chapitre.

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
   chaîne : pas d'allocation, quelques millisecondes pour N = 3600. *(Remplacé en 2.3a par des
   points de reprise : au plus ⌈N/64⌉ hachages par clé, 1 040 octets.)*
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

- Dépendances prises dans le cache local de cargo (réseau coupé depuis WSL au début de l'étape) :
  `sha2` 0.11, `hmac` 0.13, `subtle` 2.6, `ml-dsa` =0.1.0-rc.3 (version corrigée de la faille de
  division de la phase 1). À mettre à jour à l'occasion.
- `cargo test`, `cargo clippy --all-targets` (aucun avertissement), `cargo fmt` : OK, rustc 1.100.1.
- `cargo build --release --lib --target riscv32imac-unknown-none-elf` et
  `--target thumbv7em-none-eabihf` : OK. C'est la preuve qu'aucune dépendance n'utilise la
  bibliothèque standard en douce.

---

## Le simulateur (`phase2-remoteid/simulateur/`)

Un programme sur PC qui fait voler un drone pendant N intervalles, sur un canal radio simulé
(pertes, latence, gigue), vers un récepteur dont l'horloge peut être décalée, en présence
d'attaquants. Tout est en temps simulé : on fabrique toutes les trames, on leur applique le canal,
on les trie par heure d'arrivée, puis on les donne au récepteur de `tesla-rid`.

| Source | Ce qu'elle fait |
|---|---|
| Légitime | le vrai drone : un message par intervalle à +100 ms, puis 2 blocs de fin de vol |
| Usurpateur | même identifiant, mais sa propre chaîne (le cas DroneSim) ; K trames par intervalle |
| Rejoueur | renvoie les trames du drone telles quelles, avec un retard |
| Falsificateur | forge un message pour l'intervalle j avec K_j dès qu'il l'a entendue (ou plus tard) |

Les attaquants entendent le drone sans perte (hypothèse défavorable au défenseur).

**Attribution des verdicts** : le récepteur ne sait pas qui a envoyé quoi, le simulateur si. Il
tient une liste « fantôme » des messages mis en attente, avec leur source, et rapproche chaque
`Authentifie` de cette liste. À chaque trame, il vérifie que ses déductions concordent avec le
récepteur (nombre d'échecs d'étiquette, taille de la file d'attente) : une incohérence arrête la
simulation.

**Générateur aléatoire** : SplitMix64, écrit à la main, vérifié contre les valeurs de référence
(recalculées avec Python). Pas cryptographique, mais reproductible : même graine, même rapport.

**Tests** : 5 pour le générateur, 7 scénarios (`tests/scenarios.rs`).

**Lancer la démonstration** : `cargo run --release -- --demo` (environ 4 minutes, voir
« Coût de calcul » plus bas). La liste des options (pertes, gigue, décalage d'horloge,
attaquants…) est en tête de `src/main.rs`.

### Résultats (vol d'une heure, 3 600 intervalles d'1 s, d = 2, récepteur à 64 places)

| Scénario | Drone légitime | Attaquants | Faux acceptés |
|---|---|---|---|
| 1. Canal parfait | 3 600 / 3 600 authentifiés, délai 2 005 ms | — | 0 |
| 2. 30 % de pertes, gigue 80 ms | 2 439 reçus, **2 439 authentifiés**, délai moyen 2 537 ms, max 8 038 ms | — | 0 |
| 3. Usurpateur + rejeu à 2 s + falsificateur, 10 % de pertes | 3 250 reçus, 3 250 authentifiés | usurpateur : 0 / 3 199 (`EtiquetteInvalide`) ; rejeu : 0 / 3 237 (`TropTard`) ; falsificateur : 0 / 3 211 (`TropTard`) | **0** |
| 4. Horloge du récepteur en retard de 3 s, qu'il croit exacte ; relais à 3 s + falsification | 0 / 3 600, **tous `Prematuree`** | falsificateur : **3 600 / 3 600** | **3 600** |
| 5. Même retard de 3 s, mais borne annoncée de 3,5 s | 3 600 / 3 600 | rejeu et falsificateur : tous `TropTard` | 0 |
| 6. Inondation : 10 trames d'usurpateur par intervalle | 3 600 / 3 600 | 0 / 36 000 | 0 |

### Ce qu'on en retient

1. **Les pertes ne coûtent que du délai.** Un message reçu est authentifié dès qu'UNE clé plus
   récente arrive, quelle qu'elle soit : la chaîne permet de remonter. Avec 30 % de pertes, le
   délai moyen passe de 2,0 à 2,5 s (au pire 8 s, après une série de pertes).
2. **Avec une horloge correcte, aucune des trois attaques ne passe**, sur 9 647 tentatives.
3. **Pourquoi seulement 309 `CleInvalide` pour l'usurpateur** : il émet à +200 ms, après le vrai
   drone (+100 ms). Sa clé est alors « déjà connue » et ignorée. Elle n'est contrôlée (et rejetée)
   que quand la trame du vrai drone a été perdue, soit environ 10 % du temps.
4. **L'horloge est le point faible, mais une attaque sur l'horloge se voit.** Dans le scénario 4,
   l'attaquant fait accepter 100 % de ses faux messages. Mais pour cela, il doit retarder les
   trames du vrai drone : celles qui arrivent directement sont toutes rejetées comme « en avance ».
   **Recommandation** : un détecteur qui voit des trames du drone rejetées comme `Prematuree`
   doit lever une alarme « horloge suspecte » et cesser de faire confiance (à ajouter au
   récepteur).
5. **Tolérer un retard d'horloge coûte du délai.** Une borne trop large bloque le drone légitime :
   avec une horloge exacte, la borne doit rester sous **d × T_int moins le décalage d'émission et
   la latence**, ici 2 000 − 105 = **1 895 ms** (vérifié : tout passe à 1 894 ms, tout est rejeté
   `TropTard` à 1 895 ms). Pour tolérer 3 s de retard, il faudrait d = 4, donc 4 s d'attente.
   C'est le compromis central de TESLA : **sûreté de l'horloge contre réactivité**.
6. **Inondation** : avec 64 places, 10 fausses trames par intervalle ne gênent pas. Avec 8 places
   (test `inondation_par_un_usurpateur_sature_la_memoire`), des messages légitimes sont perdus
   (`MemoirePleine`). Il faut environ (K + 1) × (d + 1) places pour K trames d'usurpateur par
   intervalle. Le récepteur ne peut pas trier avant d'avoir la clé : c'est un déni de service
   inhérent à TESLA, à borner par la mémoire.

### Coût de calcul : l'émetteur devra être optimisé

*(Corrigé à l'étape 2.3a, voir [RESULTATS-2.3.md](RESULTATS-2.3.md).)*

La démonstration prend environ 4 minutes, presque entièrement dans l'émetteur : il recalcule K_i
à partir de la graine à chaque intervalle (N − i hachages). Pour N = 3 600, les premiers
intervalles coûtent environ 7 200 HMAC (K_i et la clé révélée). C'est acceptable sur PC, à
mesurer sur microcontrôleur. Solution connue : garder des « points de reprise » tous les √N clés
(60 clés de 16 octets, soit 960 octets), ce qui ramène le coût à 60 hachages au plus par intervalle.

## Reste à faire (étape 2.3)

- **Temps constant sur la cible** : vérifier avec cargo-checkct que la comparaison des étiquettes
  reste en temps constant une fois compilée (ARM d'abord, à cause du bug de binsec sur RISC-V).
  *Fait en 2.3b (ARM, RISC-V, x86), voir [RESULTATS-2.3.md](RESULTATS-2.3.md).*
- **Alarme « horloge suspecte »** dans le récepteur (point 4 ci-dessus). *Fait en 2.3a, voir [RESULTATS-2.3.md](RESULTATS-2.3.md).*
- **Points de reprise** dans l'émetteur (coût de calcul). *Fait en 2.3a : démo en 4,5 s.*
- **Lier l'identifiant** : vérifier que les messages authentifiés annoncent bien l'identifiant de
  l'ancrage (au décodage des messages F3411). *Fait en 2.3c.2 : le détecteur de `rid-auth`
  compare le Basic ID à l'identifiant signé (`AutreIdentifiant` sinon).*

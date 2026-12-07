# Étape 2.3 : consolider la bibliothèque, puis le banc virtuel

Étape commencée le 6 décembre 2026. Elle est découpée en trois :

| Partie | Contenu | Statut |
|---|---|---|
| 2.3a | Deux améliorations de `tesla-rid` tirées du simulateur : alarme d'horloge, points de reprise | ✅ |
| 2.3b | Temps constant de l'émetteur et du récepteur sur la cible (cargo-checkct : ARM, RISC-V, x86) | ✅ |
| 2.3c | Banc virtuel : trames Wi-Fi réelles sur radios simulées (`mac80211_hwsim`) | en cours |

Comme toujours, les tests ont été écrits d'abord : ils ont échoué à la compilation (méthodes
`alarme`, `pas_de_reprise`, `alarme_ms`, variante `HorlogeSuspecte` absentes), puis ont
passé après l'implémentation.

---

## 2.3a.1 L'alarme d'horloge

**Le problème** (vu au simulateur, étape 2.2) : si l'horloge du récepteur retarde plus que la
borne qu'il croit respecter, un attaquant qui relaie les trames du drone avec ce retard peut
faire accepter des messages forgés avec des clés déjà publiques. 3 600 faux messages acceptés
sur un vol d'une heure.

**L'observation** : dans ce cas, les VRAIES trames du drone, reçues directement, paraissent
« en avance » (`Prematuree`). Jusqu'ici on les jetait sans regarder.

**L'idée** : on regarde quand même la clé révélée d'une trame en avance. Si elle se relie à la
chaîne, la trame vient forcément du vrai drone, puisque personne d'autre ne connaît cette clé.
Le drone est donc réellement dans un intervalle que notre horloge croit futur : **c'est une
preuve que l'horloge retarde, pas un soupçon**. Un attaquant ne peut pas déclencher cette alarme
à tort : il lui faudrait une clé pas encore révélée.

**La réaction** : le récepteur signale `AlarmeHorloge`, **jette tous les messages en attente**
(ils ont pu être acceptés grâce à l'horloge fausse) et refuse ensuite tout bloc
(`HorlogeSuspecte`). Il faut resynchroniser l'horloge et recommencer avec un récepteur neuf.

**Garde-fou contre le déni de service** : la vérification d'une clé en avance n'a lieu que si elle
est à au plus 16 crans de la dernière clé connue (`LIMITE_CLE_EN_AVANCE`). Une clé annoncée comme
K_1000000 reste rejetée sans un seul hachage, comme avant.

**Tests ajoutés** (`tests/protocole.rs`) :

| Test | Ce qu'il vérifie |
|---|---|
| `vraie_trame_en_avance_declenche_l_alarme_horloge` | vraie clé en avance → alarme |
| `apres_l_alarme_tout_est_refuse_et_l_attente_videe` | un faux message en attente est jeté à l'alarme ; une trame valide est ensuite refusée |
| `fausse_cle_en_avance_pas_d_alarme` | la clé d'un usurpateur ne déclenche rien |
| `cle_en_avance_trop_lointaine_pas_verifiee` | au-delà de 16 crans, pas de vérification |
| `bloc_arrive_avant_son_heure_refuse` (modifié) | clé corrompue en avance : simple rejet, ni alarme ni clé retenue |

## 2.3a.2 Les points de reprise

**Le problème** : l'émetteur recalculait K_i depuis la graine à chaque intervalle, soit jusqu'à
N hachages. La démonstration du simulateur prenait 4 minutes.

**La solution** : la chaîne garde une clé tous les ⌈N/64⌉ crans (65 clés de 16 octets, soit
1 040 octets, sans allocation). Pour obtenir K_i, on part du point de reprise au-dessus et on
descend. Pour N = 3 600, cela fait au plus 57 hachages au lieu de 3 600. Le calcul complet n'a lieu
qu'une fois, avant le vol.

**Tests ajoutés** (`tests/chaine.rs`) : `points_de_reprise_meme_resultat_que_le_calcul_naif`,
qui compare chaque clé au calcul naïf pour N = 1, 2, 3, 63, 64, 65, 100, 127, 128, 129, 1000 et
3600 (cas limites autour des multiples de 64), et `au_plus_un_pas_de_hachages_par_cle`.

**Effet mesuré** : démonstration complète du simulateur en **4,5 s au lieu de 242 s**.

## Résultats du simulateur après 2.3a (vol d'une heure)

Les scénarios 1, 2, 3, 5 et 6 sont inchangés (voir `RESULTATS-2.2.md`). Le scénario 4 change, et
un scénario 4 bis montre la limite :

| Scénario | Drone légitime | Attaquants | Faux acceptés |
|---|---|---|---|
| 4. Horloge en retard de 3 s, se croit exacte ; relais + falsification | 3 premières trames `Prematuree`, la 3ᵉ lève l'**alarme à t = 3,1 s** ; puis tout `HorlogeSuspecte` | tout `HorlogeSuspecte` | **0** (contre 3 600 avant) |
| 4 bis. Même attaque, et l'attaquant **brouille** les trames directes du drone | rien reçu | relais et faux : 3 600 / 3 600 | **3 600** |

**Ce qu'on en retient** :

- L'alarme coupe court à l'attaque sur l'horloge **avant le premier faux message** : la 3ᵉ vraie
  trame arrive avant le premier relais (3 s de retard).
- **Limite** : la détection suppose que le récepteur entende le vrai drone directement. Un
  attaquant qui brouille le drone ET retarde l'horloge du récepteur (leurrage GNSS, par exemple)
  gagne toujours. Contre lui, il ne reste que la borne d'horloge elle-même : une horloge
  fiable (GNSS authentifié, comme Galileo OSNMA, ou une horloge locale stable) et une borne
  annoncée honnête. C'est la limite fondamentale de TESLA, déjà notée par la RFC 4082.
- Le brouillage reste détectable autrement (perte totale des trames directes), mais ce n'est pas
  du ressort du protocole.

## 2.3b Temps constant, prouvé par binsec (cargo-checkct)

Réalisé le 7 décembre 2026, avec le même outillage que l'étape 6 de la phase 1
(`phase2-checkct/`) : cargo-checkct 0.1.0, binsec 0.11.3, nightly-2026-10-06.

### Ce qui est secret, et donc ce qu'on vérifie

Le plan initial disait « la comparaison des étiquettes ». C'était **la mauvaise cible** : quand le
récepteur vérifie une étiquette, la clé a déjà été révélée, elle est publique. Ce qui est secret
dans TESLA, c'est **côté émetteur** : la graine K_N et chaque clé K_i tant qu'elle n'a pas été
révélée (jusqu'à l'intervalle i + d). Si le temps de calcul de l'émetteur dépendait de ces clés,
quelqu'un qui le mesure pourrait en apprendre assez pour forger des messages **avant** la
révélation. C'est le cœur de l'analyse. Le récepteur est vérifié quand même, par défense en
profondeur : un autre usage de la bibliothèque, ou une erreur de protocole, ne doit pas ouvrir de
fuite.

La signature ML-DSA de l'ancrage est **exclue** volontairement : sa boucle de rejet fait varier
le temps selon le secret par conception (FIPS 204 l'admet), binsec la signalerait forcément.

### Le driver

`tesla-rid/checkct/` (créé par `cargo checkct init`), `driver/src/driver.rs`, 7 points d'entrée.
Ce que fournit `PrivateRng` est secret, ce que fournit `PublicRng` est public quelconque. binsec
prouve, sur tous les chemins, qu'aucun branchement, aucun accès mémoire et aucune division
(dividende ou diviseur) ne dépend d'un secret.

| Point d'entrée | Ce qu'il exerce | Secret |
|---|---|---|
| `temoin_fuite` | lecture d'une table à un indice secret (**doit** fuir) | l'indice |
| `hachages_f_et_f_prime` | F et F' (HMAC-SHA-256 tronqué) | la clé |
| `chaine_et_points_de_reprise` | construction de la chaîne (N = 130, pas = 3), puis K_0, K_128, K_130 | la graine |
| `calcul_etiquette` | étiquette d'un message public, intervalle public | K'_i |
| `emetteur_bloc` | `Emetteur::nouveau` puis `bloc` pour i = 1, 100, 131 | la graine |
| `verification_etiquette` | comparaison à une étiquette reçue (défense en profondeur) | K'_i |
| `controle_de_chaine` | `relie` : la clé reçue se relie-t-elle 5 crans plus bas ? (défense en profondeur) | la clé reçue |

### Une difficulté : l'indice symbolique

Première version : l'indice i des deux points d'entrée « chaîne » et « émetteur » était un public
**quelconque** (symbolique). Résultat : `unknown` sur les 3 cibles, à 300 s puis encore à 1 800 s.
Le volume de calcul n'était pas la cause, l'explication est ailleurs. Avec i symbolique, binsec
doit lire une clé secrète à une adresse symbolique (`points[⌈i/pas⌉]`), puis hacher une formule
« si k = 0 alors… sinon si k = 1… » sur 45 clés. Il doit aussi explorer un chemin par nombre de
crans à descendre.

Or la propriété qu'on veut, c'est l'indépendance vis-à-vis du **secret**. Le temps a le droit de
dépendre de i, qui est public. On a donc fixé i à quelques valeurs **concrètes** qui couvrent
chaque branche du code : clé sur un point de reprise, clé à descendre d'un cran, clé = graine,
cas i ≤ d (on répète K_0), cas courant, cas i > N (plus d'étiquette). Chaque point d'entrée
devient alors un seul chemin d'environ 1,9 million d'instructions, analysé en 4 à 5 s.

**Limite assumée** : la preuve vaut pour ces valeurs de i (et N = 130). Les branches du code qui
dépendent de i (bornes, i ≤ d, i > N, `min` avec N dans `Chaine::cle`) sont toutes parcourues par
ces valeurs, mais binsec ne prouve rien pour les autres i. Pour une autre longueur N, les boucles sont les mêmes, seuls leurs nombres de tours (publics)
changent.

### Résultats

`cargo checkct run --checks control-flow,memory-access,dividend,divisor`, profil release, 12 s au
total :

| Point d'entrée | thumbv7em (ARM) | riscv32imac | x86_64 |
|---|---|---|---|
| `temoin_fuite` | insecure ✔ (0x0206da) | insecure ✔ (0x011740) | insecure ✔ (0x20221d) |
| `hachages_f_et_f_prime` | secure | secure | secure |
| `chaine_et_points_de_reprise` | secure | secure | secure |
| `calcul_etiquette` | secure | secure | secure |
| `emetteur_bloc` | secure | secure | secure |
| `verification_etiquette` | secure | secure | secure |
| `controle_de_chaine` | secure | secure | secure |

**Ce qu'on en retient** :

- Le témoin fuit sur les trois cibles : l'outillage détecte bien une fuite, les `secure` ont un
  sens.
- **L'émetteur est en temps constant vis-à-vis de ses clés** sur ARM et x86, de la graine jusqu'au
  bloc diffusé : hachages SHA-256/HMAC (crates `sha2` 0.11, `hmac` 0.13), descente depuis les
  points de reprise, calcul d'étiquette. Les divisions de `Chaine::nouvelle` (`i % pas`,
  `i / pas`) ne portent que sur des indices publics : binsec ne les signale pas.
- Les comparaisons du récepteur (`ct_eq` de `subtle`) le sont aussi.
- Les verdicts **RISC-V** sont donnés pour mémoire : binsec décode mal `c.lw`/`c.ld` (voir
  `phase2-checkct/README.md`), ses verdicts sur cette cible ne sont pas fiables, dans un sens
  comme dans l'autre. La cible visée (ESP32-C5) étant RISC-V, il faudra y revenir quand ce bogue
  sera corrigé.
- **Hors analyse** : l'ESP-IDF, la pile radio et la signature ML-DSA. checkct ne couvre pas non
  plus aarch64, ni les effets de cache ou de micro-architecture au-delà de son modèle (adresses et
  branchements).

Pour reproduire (dans WSL, depuis `phase2-remoteid/tesla-rid`, pas depuis `checkct/`) :

```bash
eval $(opam env --switch=checkct)
unset CARGO_TARGET_DIR
cargo checkct run --timeout 1800 --jobs 4 --checks control-flow,memory-access,dividend,divisor
```

## 2.3c Le banc virtuel

Décisions du 7 décembre 2026 : l'émetteur est d'abord écrit **en Rust** (le C avec FFI viendra
quand une carte sera en vue), et l'ancrage ML-DSA voyage **dans les trames**, découpé en messages
d'authentification, pour mesurer le vrai délai d'amorçage et exposer l'ancrage aux attaques.

| Partie | Contenu | Statut |
|---|---|---|
| c.1 | Crate `rid-trames` : messages F3411, paquet, beacon Wi-Fi ; vérifié contre la référence C | ✅ |
| c.2 | Transport de l'ancrage et des blocs TESLA dans les pages d'authentification ; lier l'identifiant | à faire |
| c.3 | Binaires émetteur (4 modes) et détecteur, sur deux radios `mac80211_hwsim` | à faire |
| c.4 | Campagnes de mesure : rejets par attaque, délai d'amorçage, octets ajoutés | à faire |

### 2.3c.1 Les trames : `rid-trames`

**Ce que c'est** : un crate `no_std` sans allocation (comme `tesla-rid`, pour pouvoir tourner sur
la carte) qui encode et décode, octet pour octet :

| Module | Contenu |
|---|---|
| `message` | en-tête commun (type sur 4 bits, version 2), **Basic ID** (identifiant), **Location** (champs gardés sous forme encodée, sans perte ; conversions en degrés, m, m/s avec les formules de la référence) |
| `auth` | pages **Authentication** : `paginer` (1 à 255 octets → 1 à 12 pages ; page 0 : 17 octets + dernière page, longueur, horodatage ; pages suivantes : 23 octets), décodage avec les contrôles de la référence, `Reassembleur` (pages dans n'importe quel ordre, sur plusieurs trames) |
| `pack` | **Message Pack** : 1 à 9 messages ; mêmes règles de contenu que la référence (au plus 2 Basic ID, 16 pages d'auth., 1 de chaque autre type) |
| `beacon` | trame **beacon 802.11** : en-tête de gestion, champs fixes, SSID, débits, élément fournisseur (OUI FA:0B:BC, type 0x0D, compteur, paquet) ; `extraire` (robuste aux trames tronquées ou malformées) ; en-tête **radiotap** (`sans_radiotap`, `RADIOTAP_MINIMAL` pour l'émission) |

**La source du format** : F3411 est payante, non lue. Le format vient de la bibliothèque de
référence **opendroneid-core-c** (Apache-2.0, commit `9af94af` du 28 novembre 2026), celle
qu'utilisent DroneSim et les applications Android de réception.

**L'oracle** : plutôt que de se fier à notre lecture du C, les tests **appellent la référence
elle-même**. Le sous-crate `rid-trames/oracle` la compile (`cc`, dans `build.rs`, sources prises dans
`$ODID_SRC` ou `~/depots/opendroneid-core-c`, rien n'est copié) avec une petite cale C
(`cale.c`, fonctions à arguments simples), et l'expose par FFI. Il n'est compilé que pour les
tests (`dev-dependency`) : la bibliothèque elle-même reste sans C.

**Tests** (écrits d'abord : échec de compilation, puis 1 échec qui venait d'une erreur du test
lui-même, « 64 octets = 3 pages » alors qu'il en faut 4, la référence le confirme) :

| Fichier | Tests | Ce qu'ils vérifient |
|---|---|---|
| `tests/oracle.rs` | 7 | Basic ID : mêmes octets que la référence. Location (4 jeux : courant, vitesse > 63,75 m/s et cap ouest, tout « inconnu », hémisphère sud-ouest et altitude maximale) : nos décodage + ré-encodage redonnent ses octets, nos grandeurs = son décodeur. Pages d'auth. pour 13 longueurs (1 à 255, autour des limites de page) : mêmes octets. Paquet : la référence le relit et le ré-encode à l'identique. **Beacon : mêmes octets que la référence** (sauf l'horodatage, pris sur l'horloge, recopié), et son beacon est relu par nous |
| `tests/format.rs` | 17 | réassemblage dans l'ordre, à l'envers, avec pages manquantes, changement de type ; refus : pagination vide ou > 255 octets, page 0 incohérente, paquet vide, > 9 messages, 2 Location, tronqué, imbriqué ; beacon : SSID invalide, tampon court, autre OUI (format français), autre type de trame, **toutes les troncatures** ; radiotap |

**Une limite notée dans le code** : F3411 ne relie pas entre elles les pages d'une même charge
d'authentification (pas de numéro de charge). Si deux charges s'entremêlent, par perte ou parce
qu'un attaquant injecte des pages, le réassembleur peut rendre un mélange des deux. C'est à la
couche du dessus de le détecter : étiquette TESLA ou signature de l'ancrage (c.2).

## Vérifications

- `rid-trames` : 24 tests (oracle 7, format 17), clippy sans avertissement, `cargo fmt`.
  Compile sans std pour `riscv32imac-unknown-none-elf` et `thumbv7em-none-eabihf`.
- `tesla-rid` : 53 tests (chaîne 13, étiquettes 7, format 5, ancrage 7, protocole 21), clippy
  sans avertissement, `cargo fmt`. Compile sans std pour `riscv32imac-unknown-none-elf` et
  `thumbv7em-none-eabihf`.
- `simulateur` : 13 tests (aléa 5, scénarios 8), clippy sans avertissement.

## Reste à faire

- **2.3c.2 à c.4** : transport de l'ancrage et des blocs, émetteur et détecteur, mesures.
- **Lier l'identifiant** : vérifier que les messages authentifiés annoncent bien l'identifiant de
  l'ancrage (au décodage des messages F3411, en 2.3c).

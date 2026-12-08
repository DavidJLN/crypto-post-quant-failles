# Étape 2.3 : consolider la bibliothèque, puis le banc virtuel

Étape commencée le 6 décembre 2026. Elle est découpée en trois :

| Partie | Contenu | Statut |
|---|---|---|
| 2.3a | Deux améliorations de `tesla-rid` tirées du simulateur : alarme d'horloge, points de reprise | ✅ |
| 2.3b | Temps constant de l'émetteur et du récepteur sur la cible (cargo-checkct : ARM, RISC-V, x86) | ✅ |
| 2.3c | Banc virtuel : trames Wi-Fi réelles sur radios simulées (`mac80211_hwsim`) | ✅ |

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

Réalisé le 7 décembre 2026, avec le même outillage que
`phase2-checkct/` : cargo-checkct 0.1.0, binsec 0.11.3, nightly-2026-10-06.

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
| c.2 | Transport de l'ancrage et des blocs TESLA dans les pages d'authentification ; lier l'identifiant | ✅ |
| c.3 | Binaires émetteur (4 modes) et détecteur, sur trois radios `mac80211_hwsim` | ✅ |
| c.4 | Campagnes de mesure : délai d'amorçage, octets ajoutés, déni de service par faux fragments | ✅ |
| c.5 | Parade au déni de service : tête d'empreintes, réserve de morceaux ; mesurée sur le banc | ✅ |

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

### 2.3c.2 TESLA dans les trames : `rid-auth`

Un nouveau crate `no_std` relie `tesla-rid` (le protocole) et `rid-trames` (le format). Dans
`tesla-rid`, un seul ajout : la signature en octets et inversement (`signature_en_octets`,
`signature_depuis_octets`, `TAILLE_SIGNATURE` = 2 420), avec son test.

**Une contrainte de la référence fixe la forme** : son décodeur range les pages
d'authentification d'un paquet par numéro de page. Un paquet ne peut donc porter qu'**une seule
charge**, de 255 octets au plus. Chaque trame porte ainsi Basic ID + Location + une charge de type
privé `0xA`, dont le premier octet dit ce qu'elle contient :

| Charge | Contenu | Taille | Pages | Messages du paquet |
|---|---|---|---|---|
| bloc TESLA | `01` + bloc (intervalle, étiquette 10 o, clé révélée 16 o) | 32 o | 2 | 4 (103 o) |
| fragment d'ancrage | `02`, n° (0 à 16), nombre (17), ≤ 152 o d'ancrage | ≤ 155 o | ≤ 7 | ≤ 9 (≤ 228 o) |

L'ancrage diffusé fait **2 477 octets** : paramètres 57 + signature ML-DSA-44 2 420 (clé publique
pré-installée, comme décidé en 2.1). Cela fait **17 fragments**. 152 octets par fragment est le
plus que permet un paquet de 9 messages une fois le Basic ID et la Location placés.

**Ce que l'étiquette couvre : les 50 octets exacts du Basic ID et de la Location de la trame
bloc.** Deux conséquences :
- la position est authentifiée, et pas seulement « un message » ;
- **l'identifiant est lié à l'ancrage** : le détecteur vérifie que le Basic ID annonce
  l'identifiant des paramètres signés (`AutreIdentifiant` sinon), et l'étiquette empêche de le
  changer. C'était le point ouvert « lier l'identifiant » de 2.2.

Les trames « fragment » portent aussi un Basic ID et une Location (F3411 les exige), mais **non
authentifiés**. Seules les positions des trames bloc le sont, une fois par intervalle (1 s), ce
qui suffit pour la cadence de position exigée par F3411.

**Le détecteur** (`Detecteur<CAPACITE>`) fonctionne en deux phases :
1. **amorçage** : il recolle les fragments (dans n'importe quel ordre, doublons compris), puis
   vérifie la signature avec la clé publique pré-installée. En cas d'échec, il jette tout et
   recommence au cycle suivant. Les blocs reçus pendant ce temps sont signalés
   `BlocAvantAncrage` : sans K_0 ni les paramètres, rien ne permet de les vérifier ;
2. **vérification** : chaque trame bloc passe au récepteur TESLA de `tesla-rid`.

Signaux : `AncrageComplet`, `AncrageRefuse`, `BlocAvantAncrage`, `NonAuthentifie` (trame sans
charge de notre type), `AutreIdentifiant`, `Authentifie` (avec Basic ID et Location décodés),
`Rejete` (raisons de `tesla-rid`), `AlarmeHorloge`, `Malforme`.

**Limite connue (déni de service sur l'amorçage)** : rien n'authentifie un fragment avant que
l'ancrage soit complet. Un attaquant qui injecte sans cesse un faux fragment n° k empêche
l'ancrage de passer. ~~C'est l'équivalent d'un brouillage, contre lequel le protocole ne peut
rien.~~ **Corrigé par la mesure (2.3c.4)** : c'est bien moins cher qu'un brouillage. Un faux
fragment toutes les 2 secondes suffit. Voir §2.3c.4 et les parades proposées.

**Tests** (`tests/flux.rs`, 11, écrits d'abord). Calendrier simulé : par intervalle d'une seconde,
une trame bloc à +100 ms puis 3 trames fragment à +300, +500 et +700 ms ; d = 2.

| Test | Ce qu'il vérifie |
|---|---|
| `ancrage_en_17_fragments_qui_tiennent_dans_un_paquet`, `trame_bloc_quatre_messages` | tailles ; fragment n° 17 et intervalle 0 refusés |
| `vol_complet_authentifie_apres_l_amorcage` | ancrage complet au 17ᵉ fragment (intervalle 6, +500 ms) ; blocs 1 à 6 `BlocAvantAncrage` ; puis **intervalles 7 à 18 tous authentifiés, avec la bonne position, chacun au moment où sa clé est révélée** (bloc de i + 2) ; aucun rejet |
| `fragments_dans_le_desordre_et_repetes` | ordre inverse et doublon : un seul `AncrageComplet` |
| `fragment_corrompu_ancrage_refuse_puis_cycle_suivant_accepte` | un bit de la signature retourné → `AncrageRefuse(SignatureInvalide)`, puis le cycle suivant passe |
| `ancrage_signe_par_une_autre_cle_refuse` | usurpateur avec même identifiant et sa propre clé : refusé, rien d'authentifié |
| `position_modifiee_etiquette_invalide` | latitude modifiée dans la trame bloc 9 → `EtiquetteInvalide` pour 9 ; 8 et 10 authentifiés |
| `usurpateur_sans_authentification_signale_non_authentifie` | même identifiant, autre position, sans charge → `NonAuthentifie` |
| `bloc_avec_un_autre_identifiant_signale` | trame bloc recopiée avec un autre identifiant → `AutreIdentifiant` ; l'originale passe |
| `rejeu_tardif_trop_tard` | trame bloc 8 rejouée pendant l'intervalle 12 → `TropTard` ; l'originale authentifiée une seule fois |
| `paquets_malformes_signales_sans_panique` | paquet tronqué, vide, sous-type inconnu, fragment au nombre total faux → `Malforme` |

Les 11 tests ont passé du premier coup. Pour vérifier qu'ils ne passaient pas trop facilement,
une **mutation** a été faite : l'étiquette ne couvrait plus la Location. Résultat : 4 tests
échouent, dont `position_modifiee_etiquette_invalide`. La mutation a ensuite été annulée.

**Temps d'amorçage, à ce calendrier** : 17 fragments à 3 par seconde, puis d = 2 intervalles.
La première position est donc authentifiée environ **8 s** après le début de la réception. Ce
chiffre dépend du nombre de trames par seconde qu'on s'autorise : à mesurer en c.4.

### 2.3c.3 Le banc : `banc`, sur radios simulées

**Le montage.** Le module noyau `mac80211_hwsim` crée trois radios Wi-Fi simulées, reliées
entre elles dans le noyau : aucune onde n'est émise. `banc/preparer.sh` est lancé une fois avec
`sudo`. Il passe les trois radios en mode moniteur sur le canal 6 et copie les deux programmes
dans `~/banc-rid/`. Il leur donne la seule capacité `cap_net_raw`, qui permet d'ouvrir des
sockets bruts : les programmes tournent ensuite sans `sudo`. Il faut relancer le script après
chaque recompilation, parce qu'une copie neuve perd la capacité.

| Radio | Rôle | Programme |
|---|---|---|
| `wlan0` | drone légitime | `emetteur --mode legitime` |
| `wlan1` | détecteur au sol | `detecteur` |
| `wlan2` | attaquant | `emetteur --mode usurpateur / rejeu / falsification` |

**Le code** (crate `banc`, avec std ; un seul module `unsafe`, `radio`, qui contient les appels
système commentés) :

| Module | Rôle |
|---|---|
| `radio` | socket `AF_PACKET` lié à une interface ; émission avec l'en-tête radiotap minimal, capture sans lui ; adresse MAC lue dans `/sys` |
| `calendrier` | par seconde : 1 trame bloc puis n − 1 trames fragment, réparties à intervalles réguliers ; les fragments tournent de 0 à 16 |
| `trajectoire` | cercle de 100 m de rayon autour de Paris, à 150 m d'altitude et 10 m/s ; conversion en champs F3411 avec l'arrondi de la référence C |
| `attaque` | `falsifier` (déplace la latitude d'un paquet, recopie tout le reste) ; `Rejoueur` (réémet chaque trame une seule fois après un retard, pour ne pas rejouer en boucle ses propres rejeux) |
| `cles` | paire ML-DSA-44 dérivée d'une graine (banc seulement) ; la clé publique est écrite dans un fichier, que le détecteur lit : c'est la « pré-installation » |
| `bilan` | comptes de chaque signal par adresse source ; délais avant l'ancrage et avant la 1re position authentifiée |
| `options` | lecture de `--nom valeur`, sans dépendance |

Les modes de l'attaquant :
- **usurpateur** : même identifiant, positions décalées d'environ 1 km, aucune authentification.
- **rejeu** : réémet les beacons Remote ID entendus, `--retard-ms` plus tard.
- **falsification** : réémet aussitôt chaque paquet entendu, latitude décalée et étiquette
  d'origine recopiée.

**Une correction trouvée par le banc : à qui attribuer un signal ?** Au premier essai, les
rejets dus à l'attaquant apparaissaient sous l'adresse du drone. Un message TESLA est vérifié
quand une *autre* trame révèle sa clé, et le détecteur rangeait le signal sous l'adresse de
cette trame-là, celle du drone. Correction en amont, tests d'abord :
- `tesla_rid::Recepteur::recevoir` prend une **origine** opaque (`u64`), la garde avec chaque
  message en attente et la rend dans `Authentifie`, `Rejete` et `AlarmeHorloge` (3 tests) ;
- `rid_auth::Detecteur::traiter` transmet cette origine à son rapport, `FnMut(Signal, u64)`
  (1 test : falsification attribuée à l'attaquant, original au drone) ;
- le banc utilise l'adresse MAC (6 octets dans un `u64`) comme origine.

L'adresse MAC n'est pas authentifiée : un attaquant peut prendre celle du drone. Elle ne sert
ici qu'à ventiler le bilan, parce que sur le banc chaque programme garde l'adresse de sa radio.
C'est la vérité terrain de l'expérience, pas une information de sécurité.

**Résultats** : 30 s de vol, 4 trames par seconde, ε = 50 ms. Le drone est en `02:00:00:00:00:00`
et l'attaquant en `02:00:00:00:02:00`. Un essai par ligne, chiffres du bilan du détecteur.

| Essai | Côté drone | Côté attaquant |
|---|---|---|
| sans attaque | ancrage 6,5 s, 1re position 9,0 s ; **22 authentifiés**, 6 blocs avant ancrage | — |
| usurpateur | 22 authentifiés | **120 `non_authentifie`**, aucun authentifié |
| rejeu, retard 3 s (> d·T = 2 s) | 22 authentifiés | **24 `rejete_trop_tard`**, 3 blocs avant ancrage, aucun authentifié |
| rejeu, retard 0,5 s (< d·T) | 22 authentifiés | **23 `authentifie`**, 5 blocs avant ancrage |
| falsification, +10 000 × 1e-7 ° | 22 authentifiés | **22 `rejete_etiquette_invalide`**, aucun authentifié |

Ce que disent ces chiffres :
- **Le drone n'est jamais gêné** : 22 positions authentifiées dans tous les essais. Ce sont les
  intervalles 7 à 28. Les 6 premiers tombent avant l'ancrage, et les 2 derniers attendent des
  clés révélées après la fin de l'écoute.
- **L'usurpation et la falsification ne passent jamais.** Chaque position falsifiée est rejetée,
  une pour une.
- **Le rejeu tardif est rejeté** par la condition de sécurité de TESLA.
- **Le rejeu rapide est accepté : c'est la limite connue du relais.** Une copie identique
  réémise moins de d·T après l'original arrive avant que sa clé soit publique : rien ne la
  distingue de l'original. Elle ne dit d'ailleurs rien de faux, c'est la vraie position du vrai
  drone, avec 0,5 s de retard. Ce qu'un relais peut fausser, c'est le *lieu* de réception :
  un détecteur loin du drone le croirait proche. TESLA authentifie l'auteur et le contenu,
  pas la distance. Il faudrait pour cela une mesure physique, comme la puissance reçue ou le
  temps de vol.
- **Amorçage** : entre 5,6 et 6,5 s pour l'ancrage, selon l'instant où l'écoute commence dans
  le cycle de 17 fragments. La 1re position authentifiée arrive 2,5 s plus tard (d = 2
  intervalles). C'est cohérent avec les ~8 s prévues en c.2.
- **Pas de rejet parasite** : aucun `etiquette_invalide`, `trop_tard` ni `malforme` du côté du
  drone. Le format, les horloges et l'écart ε = 50 ms tiennent sur de vraies trames.

Une limite de mesure : émetteur et détecteur partagent l'horloge de la machine. L'écart
d'horloge a été étudié au simulateur (2.2, 2.3a), pas ici.

**Tests** (`banc/tests/banc.rs`, 10) :
- calendrier (2) ;
- trajectoire (1) ;
- falsification et rejoueur (2) ;
- aller-retour de la clé publique, y compris fichier tronqué → erreur (1) ;
- options (1) ;
- adresse MAC (1) ;
- origine et adresse (1) ;
- bilan (1).

Les tests des utilitaires `options` et `adresse_mac` ont été écrits en même temps que leur code,
pas avant. La radio elle-même se teste sur le banc.

**Reproduire** (WSL, après `cargo build --release` dans `phase2-remoteid/banc`) :

```
sudo bash phase2-remoteid/banc/preparer.sh
cd ~/banc-rid
./emetteur --mode legitime --interface wlan0 --duree-s 30 --cle-publique cle-publique.bin &
./detecteur --interface wlan1 --cle-publique cle-publique.bin --duree-s 33 [--verbeux] &
./emetteur --mode falsification --interface wlan2 --duree-s 30 &     # ou usurpateur, rejeu --retard-ms N
wait
```

### 2.3c.4 Campagnes de mesure

Script versionné : `banc/campagnes.sh` (sans sudo, après `preparer.sh`). Il écrit les CSV et les
journaux dans `~/banc-rid/mesures/`. Mesures du 7 décembre 2026 sur `mac80211_hwsim` (WSL 2).

Pour cette étape, le banc a gagné :
- un compteur d'octets émis dans l'émetteur ;
- un `--decalage` réglable pour l'usurpateur, avec 0 comme référence sans authentification ;
- le mode d'attaque `faux-fragments`, qui s'appuie sur `attaque::faux_ancrage` (test écrit
  d'abord : les 17 fragments d'un faux ancrage sont recollés puis refusés).

#### 1. Délai d'amorçage selon le nombre de trames par seconde

n trames par seconde, dont 1 bloc et n − 1 fragments. 5 essais par valeur de n. Le détecteur
démarre à un instant tiré au hasard dans le cycle des fragments, comme un détecteur qui arrive
en plein vol.

| n (trames/s) | prévu 17/(n − 1) | ancrage vérifié : moyenne (min – max) | 1re position authentifiée : moyenne (min – max) |
|---|---|---|---|
| 2 | 17,0 s | 16,5 s (16,0 – 17,0) | 19,0 s (18,5 – 19,5) |
| 3 | 8,5 s | 8,3 s (8,0 – 8,4) | 10,9 s (10,7 – 11,0) |
| 4 | 5,7 s | 5,5 s (5,3 – 5,7) | 8,0 s (7,6 – 8,5) |
| 6 | 3,4 s | 3,3 s (3,3 – 3,4) | 5,9 s (5,5 – 6,2) |
| 10 | 1,9 s | 1,8 s (1,8 – 1,9) | 4,3 s (4,0 – 4,6) |
| 18 | 1,0 s | 1,3 s (0,9 – 1,9) | 3,4 s (3,0 – 3,9) |

- **L'ancrage suit 17/(n − 1) à quelques pour cent près, quel que soit l'instant d'arrivée.**
  Les fragments tournent, donc 17 créneaux de fragment consécutifs les contiennent tous, où que
  l'on commence. Un seul essai s'en écarte vraiment : n = 18, 1,86 s au lieu d'environ 1 s.
  C'est probablement une trame manquée, qui coûte un cycle de plus. Cette cause n'a pas été
  vérifiée.
- **La 1re position authentifiée arrive entre 2,0 et 2,8 s après l'ancrage.** Il faut attendre
  la prochaine trame bloc (moins d'1 s), puis d = 2 intervalles pour que sa clé soit révélée.
  Au total, le délai vaut environ **17/(n − 1) + 2,5 s**.
- Ordre de grandeur : à 4 trames par seconde, un détecteur qui arrive voit une première position
  authentifiée au bout de **8 s**. À 10 trames par seconde, au bout de **4 s**. En dessous de
  2 s, il faudrait un ancrage plus petit, ou une signature plus courte que ML-DSA-44.

#### 2. Octets ajoutés

Le drone émet pendant 20 s. On compte les octets des trames 802.11 (sans radiotap). La référence
est un drone Remote ID ordinaire, avec Basic ID et Location, sans authentification.

| Émetteur | Trames/s | Octets/s mesurés | Taille par trame |
|---|---|---|---|
| référence | 1 | 109 | 109 |
| référence | 4 | 436 | 109 |
| authentifié | 2 | 438 | bloc 159, fragment 284 (le n° 16, plus court : 184) |
| authentifié | 4 | 996 | idem |
| authentifié | 10 | 2 665 | idem |

Les tailles mesurées sont exactement celles que donne le format : un beacon fait 59 + 25 × (nombre
de messages) octets. Ce qu'ajoute l'authentification :
- **le bloc TESLA : + 50 octets par seconde** (2 messages d'authentification), quel que soit n.
  C'est le vrai coût de TESLA en régime établi ;
- **l'ancrage : + 175 octets par trame fragment** (7 messages). C'est le coût de ML-DSA. Il
  domine tout : à n = 4, 996 octets/s au lieu de 436, soit **× 2,3** pour le même nombre de
  positions émises (les trames fragment portent aussi Basic ID et Location).

En temps d'antenne, à 6 Mb/s (débit OFDM de base, préambule de 20 µs, symboles de 4 µs) :
- trame ordinaire : 176 µs ;
- bloc : 244 µs ;
- fragment : 408 µs.

À n = 4, cela fait environ **1,5 ms par seconde, soit 0,15 % du canal**, contre 0,07 % pour la
référence. À n = 10, environ 0,4 %. Le coût en débit est donc négligeable pour le canal.
L'enjeu, c'est le délai d'amorçage (§1).

#### 3. Déni de service par faux fragments

Drone à 4 trames par seconde pendant 40 s. Un attaquant émet un fragment d'un faux ancrage
(numéros 0 à 16 à tour de rôle) toutes les `periode-ms`. 2 essais par période.

| Faux fragment toutes les… | Faux émis | Ancrage vérifié après | Ancrages refusés | Positions authentifiées |
|---|---|---|---|---|
| (pas d'attaque) | 0 | 6,5 s / 6,4 s | 0 / 0 | 32 / 32 |
| 5 s | 8 | 29,0 s / 34,4 s | 4 / 5 | 9 / 4 |
| 2 s | 20 | **jamais** / **jamais** | 7 / 7 | **0** / **0** |
| 1 s | 40 | **jamais** / 16,9 s | 7 / 2 | **0** / 21 |
| 0,25 s | 160 | **jamais** / **jamais** | 11 / 11 | **0** / **0** |

**C'est le résultat le plus important de l'étape 2.3.** Un faux fragment toutes les 2 secondes
empêche l'amorçage pendant tout le vol. Cela représente 142 octets/s, soit environ 0,02 % du
canal, sept fois moins que ce qu'émet le drone. Aucun détecteur ne vérifie alors aucune
position : on retombe sur le Remote ID d'aujourd'hui, sans authentification.

- **Ce n'est pas un brouillage**, contrairement à ce qu'affirmait la c.2. Le brouillage demande
  d'émettre en continu, et il se voit. Ici, quelques trames bien formées suffisent, et elles se
  noient dans le trafic.
- **La cause tient à la taille de ML-DSA.** Une signature classique de 64 octets (DRIP,
  RFC 9575) tient dans une seule trame, qui arrive entière ou pas du tout. Une signature
  post-quantique de 2 420 octets doit être découpée. Or rien ne relie entre eux les fragments
  d'une même signature avant qu'elle soit complète et vérifiée. **Le passage au post-quantique
  crée donc une attaque qui n'existait pas avec les signatures classiques.**
- L'essai « 1 s, 2ᵉ passage » qui réussit à 16,9 s est un coup de chance de phase entre les
  deux cycles. Il ne change pas la conclusion.

**Parades possibles (pas encore implémentées) :**
1. **Plusieurs candidats par fragment.** Le détecteur garde toutes les versions vues de chaque
   fragment et essaie les combinaisons. Mais un attaquant qui envoie une fausse version de
   chaque fragment fait monter le nombre d'essais à 2¹⁷ : la parade ne tient pas seule.
2. **Liste d'empreintes dans le fragment 0.** Le fragment 0 porterait, en plus des paramètres,
   une empreinte courte (8 octets, donc 128 octets en tout) de chacun des fragments 1 à 16. Le
   détecteur garde les versions du fragment 0. Pour chacune, il ne retient que les fragments qui
   correspondent à ses empreintes. Le nombre de vérifications ML-DSA devient alors **linéaire**
   (une par fausse version du fragment 0) au lieu d'exponentiel. Chaque vérification coûte une
   trame à l'attaquant, et une vérification ML-DSA-44 est rapide (ordre de grandeur : une
fraction de milliseconde sur PC, non mesuré ici). Le
   fragment 0 grossit de 128 octets, peut-être un fragment de plus.
3. **Séparer les sources** (adresse MAC, puissance reçue). C'est une heuristique utile en
   pratique, mais l'adresse MAC se falsifie.

La parade 2 est la plus prometteuse. Elle peut se tester sur ce banc avec la même campagne.
Elle a été faite en c.5.

### 2.3c.5 La parade : une tête d'empreintes

**Le format** (rid-auth) : l'ancrage voyage désormais en **18 fragments**.
- Le n° 0, la **tête**, porte 17 empreintes de 8 octets, soit 136 octets.
- Les n° 1 à 17, les **morceaux**, portent l'ancrage comme avant.
- Empreinte d'un morceau = SHA-256(« rid-auth fragment v1 » ‖ numéro ‖ morceau), tronqué à
  8 octets. Le numéro y entre : un vrai morceau ne peut pas être déplacé.
- Pourquoi 8 octets suffisent : pour imiter un vrai morceau, il faudrait une seconde préimage,
  environ 2⁶⁴ calculs pendant le vol. Et le résultat ne serait qu'un déni de service, pas une
  falsification, parce que la signature reste vérifiée.

**Le détecteur** (`rid_auth::detecteur`) :
- Il garde une **réserve** des 64 derniers morceaux distincts. Un doublon ne prend pas de place :
  il rafraîchit son original. Quand la réserve est pleine, le morceau vu le moins récemment sort.
- Il garde **8 têtes candidates**. Quand il faut évincer une tête, c'est celle qui a le moins de
  morceaux correspondants dans la réserve, et à égalité la plus ancienne.
- Une tête est complète quand chacune de ses 17 empreintes trouve son morceau dans la réserve.
  Il vérifie alors la signature ML-DSA, et un échec ne jette que cette tête.
- Mémoire : environ 11 Ko, sans allocation (toujours `no_std`).

**Tests** (rid-auth, écrits d'abord : ils échouaient à la compilation). Ils sont passés de 12 à 15 :

| Test | Ce qu'il vérifie |
|---|---|
| `ancrage_en_une_tete_et_17_morceaux_qui_tiennent_dans_un_paquet` | 18 fragments ; la tête = les empreintes dans l'ordre ; le numéro entre dans l'empreinte |
| `vol_complet_authentifie_apres_l_amorcage` (modifié) | ancrage complet au 18ᵉ fragment (+700 ms au lieu de +500) ; positions 7 à 18 authentifiées |
| `fragment_corrompu_ignore_puis_cycle_suivant_accepte` (modifié) | un morceau corrompu est ignoré, **sans** vérification inutile de la signature ; l'ancrage passe dès que le morceau revient propre |
| `faux_fragments_n_empechent_plus_l_amorcage` | un faux fragment après **chaque** vrai, fausse tête cohérente comprise : même instant d'ancrage, mêmes positions authentifiées |
| `la_tete_arrivee_apres_ses_morceaux_les_retrouve` | morceaux d'abord, puis 20 fausses têtes, puis la vraie : elle retrouve tout dans la réserve |
| `une_tete_qui_a_des_morceaux_n_est_pas_evincee_par_des_tetes_vides` | 20 fausses têtes sans morceaux n'évincent pas la vraie, qui en a déjà 5 |

Mutation : si l'éviction ne regarde que l'âge (et plus les morceaux), le dernier test échoue. La
mutation a ensuite été annulée.

**Sur le banc.** Mêmes conditions qu'en c.4 : drone à 4 trames par seconde pendant 40 s,
2 essais par ligne. Le mode `faux-fragments` émet maintenant un faux ancrage *cohérent* (fausse
tête et faux morceaux qui vont ensemble). L'option `--varie` tire au contraire un nouveau faux
ancrage à chaque trame, pour remplir la réserve de morceaux tous différents.

| Attaque | Faux/s | Ancrage vérifié après | Ancrages refusés | Positions authentifiées | Avant la parade |
|---|---|---|---|---|---|
| aucune | 0 | 6,2 s / 6,1 s | 0 | 32 / 32 | 32 / 32 |
| faux ancrage cohérent, 1 trame / 5 s | 0,2 | 5,9 s / 6,8 s | 0 | 32 / 32 | 9 / 4 |
| idem, 1 trame / 2 s | 0,5 | 6,7 s / 6,6 s | 0 | **32 / 32** | **0 / 0** |
| idem, 1 trame / s | 1 | 6,5 s / 6,4 s | 0 | **32 / 32** | 0 / 21 |
| idem, 4 trames / s | 4 | 6,3 s / 6,2 s | 2 / 2 | **32 / 32** | **0 / 0** |
| morceaux tous différents | 4 | 6,1 s / 6,0 s | 0 | 32 / 32 | — |
| idem | 10 | jamais / 40,7 s | 0 | **0 / 0** | — |
| idem | 20 | jamais | 0 | 0 / 0 | — |
| idem | 50 | jamais | 0 | 0 / 0 | — |

Ce que disent ces chiffres :
- **L'attaque de la c.4 ne marche plus.** Jusqu'à 4 faux fragments par seconde, autant que le
  drone émet de trames, le drone passe comme sans attaque. Les « 2 refusés » de la ligne à
  4/s correspondent au faux ancrage, complété deux fois puis rejeté : deux vérifications ML-DSA
  en 40 s.
- **Ce qui reste, c'est la saturation de la réserve.** Il faut des morceaux tous différents, à
  un rythme qui chasse un vrai morceau avant que son cycle se termine. Calcul : la réserve garde
  64 morceaux ; avec r faux morceaux par seconde plus les 3 vrais, un morceau y reste environ
  64/(r + 3) s. Il faut que ce soit moins qu'un cycle de 6 s, donc **r > 64/6 − 3 ≈ 8 trames/s**.
  C'est cohérent avec la mesure : sans effet à 4/s, bloqué à 10/s.
- **Le coût de l'attaque est multiplié par environ 16** : 8 trames par seconde au lieu de 0,5,
  soit environ 2,3 Ko/s, deux fois plus que tout ce qu'émet le drone. L'attaquant doit
  désormais parler plus fort que le drone : on se rapproche du brouillage. Et ce seuil croît
  linéairement avec la réserve : 640 places (100 Ko, rien pour un téléphone) le porteraient à
  environ 100 trames/s.
- **Une amélioration possible** (faite en 2.3c.6). À l'éviction, garder en priorité les
  morceaux qui correspondent à une tête candidate. Des morceaux au hasard ne correspondent à
  aucune tête : ils ne chasseraient plus que d'autres morceaux au hasard, et la vraie tête
  recollerait ses morceaux en au plus deux cycles. ~~L'attaquant devrait alors entretenir de
  fausses têtes partiellement nourries, ce qui coûte bien plus cher.~~ **Corrigé par la mesure
  (2.3c.6)** : les fausses têtes nourries coûtent à peine plus cher, le seuil reste vers
  8 trames/s.

**Coût de la parade sur l'amorçage** (5 essais par valeur de n, détecteur démarré au hasard
dans le cycle) : un fragment de plus par cycle, soit 18/17 = +6 % prévu.

| n (trames/s) | prévu 18/(n − 1) | ancrage, avant → après | 1re position authentifiée, avant → après |
|---|---|---|---|
| 2 | 18,0 s | 16,5 → 17,4 s | 19,0 → 19,9 s |
| 3 | 9,0 s | 8,3 → 8,8 s | 10,9 → 11,3 s |
| 4 | 6,0 s | 5,5 → 5,8 s | 8,0 → 8,3 s |
| 6 | 3,6 s | 3,3 → 3,5 s | 5,9 → 5,9 s |
| 10 | 2,0 s | 1,8 → 1,9 s | 4,3 → 4,3 s |
| 18 | 1,1 s | 1,3 → 1,2 s | 3,4 → 4,0 s |

Le coût mesuré est de +4 à +7 % sur l'ancrage, comme prévu. La 1re position authentifiée bouge
moins, parce qu'elle attend aussi la prochaine trame bloc. À n = 18, la dispersion est plus
grande que l'écart. En octets, la tête ajoute une trame de 284 octets par cycle, soit environ
1 % du débit à n = 4.

**Reproduire** : `bash phase2-remoteid/banc/campagnes.sh deni amorcage` (après `preparer.sh`).
Les mesures d'avant la parade ont été gardées hors du dépôt, dans
`~/banc-rid/mesures/*-avant-tete.csv`.

### 2.3c.6 Protéger les morceaux attendus

Fait le 8 décembre 2026, sur le Mac (bibliothèque) et la machine virtuelle Lima (banc), voir
le README §4.

**La règle** (`rid_auth::detecteur`) : quand la réserve est pleine, le morceau qui sort est le
moins récemment vu parmi ceux qu'**aucune tête candidate n'attend**. Un morceau est « attendu »
si une tête candidate annonce son empreinte à son numéro. S'ils sont tous attendus, on revient
à la règle d'avant : le moins récemment vu de tous. Coût : à chaque éviction, 64 morceaux
comparés aux 8 têtes, soit 512 comparaisons d'empreintes de 8 octets.

**Tests d'abord** :
- `des_morceaux_au_hasard_ne_chassent_pas_ceux_d_une_tete` (rid-auth) : la vraie tête et
  5 morceaux, puis 100 faux morceaux tous différents, puis les 12 morceaux restants. Il a
  **échoué** avant la règle (aucun ancrage : les 5 vrais avaient été chassés), puis passé.
- `attaque_nourrie_une_tete_puis_16_de_ses_morceaux_jamais_le_dernier`,
  `faux_fragments_selon_le_mode`, `faux_fragments_options_exclusives` (banc) : la nouvelle
  attaque de l'émetteur (`--nourries`) et le choix du mode, sortis du binaire dans
  `banc::attaque` pour être testés. Ils ont **échoué** à la compilation (`fragment_nourri`,
  `FauxFragments` absents), puis passé.
- `limite_des_fausses_tetes_nourries_chassent_encore_les_vrais_morceaux` (rid-auth) : écrit
  **après** la règle, pour fixer ce qu'elle ne couvre pas. Il ne pouvait pas échouer d'abord : la
  limite existait avant et existe encore. 7 fausses têtes et 10 morceaux de chacune chassent les
  5 vrais morceaux ; le cycle suivant du drone passe.

**La nouvelle attaque, `--nourries`** : l'attaquant envoie une fausse tête, puis 16 de ses
morceaux, jamais le 17e (une tête complète serait vérifiée, refusée et retirée), puis un autre
faux ancrage, et ainsi de suite. Ses morceaux sont tous attendus, donc protégés comme les vrais.

**Déni de service** (drone à n = 4, 40 s, 2 essais par ligne ; les mêmes faux fragments que
2.3c.4 et 2.3c.5) :

| attaque | faux fragments/s | avant (2.3c.5) : ancrage | après (2.3c.6) : ancrage | positions authentifiées |
|---|---|---|---|---|
| sans attaque | 0 | 6,1 à 6,2 s | 6,3 à 6,5 s | 32 |
| un faux ancrage cohérent, 5 000 à 250 ms | 0,2 à 4 | 5,9 à 6,8 s | 6,0 à 6,8 s | 32 |
| `varie` 250 ms | 4 | 6,0 à 6,1 s | 6,1 à 6,2 s | 32 |
| `varie` 100 ms | 10 | **jamais** / 40,7 s (0 position) | 5,9 à 6,8 s | 32 |
| `varie` 50 ms | 20 | **jamais** | 6,6 à 6,7 s | 32 |
| `varie` 20 ms | 50 | **jamais** | 5,8 à 6,4 s | 32 |
| `nourries` 250 ms | 4 | — | 6,0 à 6,7 s | 32 |
| `nourries` 100 ms | 10 | — | **jamais** | 0 |
| `nourries` 50 et 20 ms | 20 et 50 | — | **jamais** | 0 |

Ce que disent ces chiffres :
- **Les morceaux au hasard ne gênent plus rien.** À 50 faux fragments par seconde, 12 fois le
  débit du drone, l'ancrage arrive comme sans attaque. Les faux morceaux ne chassent plus que
  d'autres faux morceaux.
- **Les fausses têtes nourries retrouvent le seuil d'avant.** Leurs morceaux sont protégés comme
  les vrais, et la réserve, pleine de morceaux attendus, revient à « le plus ancien sort ». Le
  calcul de 2.3c.5 s'applique de nouveau : r > 64/6 − 3 ≈ 8 trames/s ; sans effet à 4/s, bloqué
  à 10/s. La prédiction de 2.3c.5 (« bien plus cher ») était fausse : une fausse tête de plus
  toutes les 16 trames ne coûte que 6 % de trames en plus.
- **Ce que la règle apporte quand même** : l'attaquant doit fabriquer des ancrages cohérents (tête
  et morceaux), et non plus envoyer n'importe quoi. Un brouillage aveugle ou un émetteur bogué ne
  bloque plus l'amorçage. Contre un attaquant qui connaît le format, la parade reste la taille
  de la réserve (le seuil croît linéairement avec elle, §2.3c.5).
- **Pas de règle d'éviction de plus.** Évincer d'abord les morceaux des têtes les moins
  récemment vues échouerait : l'attaquant envoie une nouvelle tête toutes les 17 trames, donc
  toujours plus récente que la vraie, que le drone n'envoie qu'une fois par cycle ; en milieu de
  cycle, ce sont les vrais morceaux qui sortiraient les premiers. Plus généralement, pendant
  l'amorçage le détecteur doit garder des données qu'il ne peut pas encore authentifier, dans
  une mémoire bornée : un attaquant qui émet plus que le drone peut toujours la remplir de
  données plausibles. Une règle ne fait que relever ce qu'il doit fabriquer. Les vrais leviers
  sont **la taille de la réserve** (le seuil croît linéairement avec elle, §2.3c.5) et
  **l'ancrage obtenu hors radio** (par Internet ou un registre, comme DRIP), qui supprime
  l'amorçage par radio et donc cette attaque : à examiner en 2.4.

**Coût sur l'amorçage** (5 essais par valeur de n, comme en 2.3c.5) : aucun. Sans attaque, la
réserve n'est jamais pleine, donc la règle ne s'applique pas.

| n (trames/s) | ancrage, 2.3c.5 → 2.3c.6 | 1re position authentifiée, 2.3c.5 → 2.3c.6 |
|---|---|---|
| 2 | 17,4 → 17,7 s | 19,9 → 20,2 s |
| 3 | 8,8 → 8,8 s | 11,3 → 11,3 s |
| 4 | 5,8 → 5,9 s | 8,3 → 8,3 s |
| 6 | 3,5 → 3,5 s | 5,9 → 6,0 s |
| 10 | 1,9 → 1,9 s | 4,3 → 4,6 s |
| 18 | 1,2 → 1,2 s | 4,0 → 3,9 s |

**Reproduire** : `bash phase2-remoteid/banc/campagnes.sh deni amorcage` (après `preparer.sh`, dans
la machine virtuelle). La campagne complète a tourné avec un émetteur dont le choix des faux
fragments était encore écrit dans le binaire ; après sa sortie dans `FauxFragments`, 6 points
(sans attaque, `varie` 250 et 20 ms, `nourries` 250, 100 et 20 ms) ont été remesurés avec les
binaires définitifs et donnent les mêmes résultats (dans le tableau, les plages couvrent les deux
séries). Mesures hors du dépôt, dans la machine virtuelle : `~/banc-rid/mesures/`.

## Vérifications

- `banc` : 14 tests, clippy sans avertissement, `cargo fmt` ; essais sur `mac80211_hwsim`
  ci-dessus.
- `rid-auth` : 17 tests, clippy sans avertissement, `cargo fmt`. Compile sans std pour
  `riscv32imac-unknown-none-elf` et `thumbv7em-none-eabihf`.
- `rid-trames` : 24 tests (oracle 7, format 17), clippy sans avertissement, `cargo fmt`.
  Compile sans std pour `riscv32imac-unknown-none-elf` et `thumbv7em-none-eabihf`.
- `tesla-rid` : 57 tests (chaîne 13, étiquettes 7, format 5, ancrage 8, protocole 24), clippy
  sans avertissement, `cargo fmt`. Compile sans std pour `riscv32imac-unknown-none-elf` et
  `thumbv7em-none-eabihf`.
- `simulateur` : 13 tests (aléa 5, scénarios 8), clippy sans avertissement.

## Reste à faire

- L'étape 2.4 : faite, voir [`RESULTATS-2.4.md`](RESULTATS-2.4.md).

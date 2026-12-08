# Étape 2.4 : comparaison avec DRIP (RFC 9575)

Étape réalisée le 8 décembre 2026, sur le Mac (bibliothèques) et la machine virtuelle Lima
(banc `mac80211_hwsim`), voir le README §4. But : mesurer, dans les mêmes conditions, notre
construction (TESLA + ancrage ML-DSA, `rid-auth`) et l'authentification normalisée par l'IETF
pour le Remote ID, DRIP (RFC 9575, signatures Ed25519).

**Résultat en une phrase** : DRIP authentifie la première position **8 à 20 fois plus vite**
(moins d'une seconde, contre 8 à 20 s) pour un débit voisin, mais il **accepte tous les
rejeux** pendant la validité de ses signatures (100 % à 3 s comme à 60 s, contre 0 % pour
TESLA), il coûte **60 fois plus de calcul** par position, et surtout **il n'existe pas de DRIP
post-quantique** : aucune signature post-quantique normalisée ne tient dans ses formats.

---

## 1. Ce qu'est DRIP

Source : [RFC 9575](https://www.rfc-editor.org/rfc/rfc9575.html), lue en entière cette fois (la
2.1 n'avait lu les sections 9 et suivantes qu'en résumé).

**Les formats** (messages Authentication F3411 de type 5, « méthode spécifique », SAM) :

| Format | SAM Type | Contenu | Taille | Pages |
|---|---|---|---|---|
| *Link* | 0x01 | une autorité (le parent) atteste la clé publique (HI) et l'identifiant (DET) de l'enfant | 137 o | 7 |
| *Wrapper* | 0x02 | le drone signe 0 à 4 messages F3411 | 89 + 25 par message | 5 à 9 |
| *Manifest* | 0x03 | le drone signe des empreintes de 8 octets des messages déjà émis | 89 + 8 par empreinte | 6 à 9 |
| *Frame* | 0x04 | format extensible : 1 octet de type + 111 octets ; types 0xF0 à 0xFF expérimentaux | ≤ 201 o | ≤ 9 |

- **La signature fait 64 octets, dans un champ de taille fixe** (Ed25519 ou ECDSA selon le
  DET). Toute charge est limitée à **201 octets** (9 pages, à cause du Bluetooth 5, §3.2.4.2).
- **Le modèle de confiance** : une chaîne de Links, de la racine jusqu'au drone, en passant par
  les registres (RAA, puis HDA). L'observateur garde en cache les clés des autorités, et peut
  compléter par DNS quand il a du réseau (§3.1.1).
- **Sur Wi-Fi** (transport « étendu »), la configuration recommandée (§6.4) envoie chaque
  seconde un paquet de jusqu'à 4 messages avec un **Wrapper étendu** (89 octets : la signature
  couvre les autres messages du même paquet), et un paquet Link.
- **Le rejeu** (§9.1) : la seule protection est la période VNB à VNA (*Valid Not Before/After*),
  « environ 2 minutes » (§3.2.4.3), voire « 3 à 5 minutes » (§9.3). Pendant ce temps, un paquet
  rejoué est valide. La RFC le dit, et compte sur l'observateur pour **comparer la position
  annoncée à ce qu'il voit** (§6.4.2) : une validation « non cryptographique ».
- **Ni TESLA, ni le post-quantique** ne sont mentionnés dans la RFC.

## 2. Écarts relevés dans la RFC

En écrivant les tests contre les exemples de l'annexe B.2.1 :

1. **Les horodatages VNB et VNA de l'exemple ne suivent pas le texte.** Le §3.2.4.3 impose les
   secondes depuis le 1er janvier 2019 (comme F3411). Le Wrapper de l'exemple porte
   VNB = 1 702 682 080 : depuis 1970, c'est le 15/12/2023 à 23:14:40 UTC ; depuis 2019, ce
   serait en 2072. L'horodatage de la page 0 (en secondes depuis 2019, lui) donne le même jour à
   18:14:40 UTC : **5 heures d'écart**, ce qui ressemble à une heure locale prise pour l'heure
   UTC.
2. **La validité de l'exemple est d'un an** (VNA = VNB + 31 536 000 s), au lieu des 2 minutes
   recommandées.
3. **Le Link de l'exemple porte le SAM Type 0x04 (Frame) au lieu de 0x01.**
4. **Le §4.2 nomme le message Location « Message Type 0x2 »** : c'est 0x1 (0x2 est
   Authentication), comme le dit le §4.3.

Aucun ne touche la cryptographie : **la signature Ed25519 du Wrapper de l'exemple est valide**,
et notre bibliothèque la vérifie (test `wrapper_de_la_rfc_verifie_avec_la_cle_de_l_exemple`).
Les errata publiés de la RFC, consultés le 8 décembre 2026 (site des errata du RFC Editor et
datatracker de l'IETF), n'en mentionnent aucun : ces écarts pourraient faire l'objet d'errata
(à déclarer sur https://www.rfc-editor.org/errata.php).

## 3. Ce qui a été construit

Tests écrits d'abord, et vus en échec (à la compilation) avant chaque partie du code.

**`rid-drip`** (nouvelle bibliothèque `no_std`, Ed25519 par `ed25519-dalek` 2.2) : Link et
Wrapper (standard et étendu), signature et vérification, période de validité ; un module
`emission` (paquets du drone) et un module `detecteur` (pour UN drone, comme celui de
`rid-auth`). 19 tests :
- contre les vecteurs de la RFC : le Wrapper de l'annexe B.2.1 est vérifié avec la clé de
  l'exemple, et refusé si on change un bit ; le Link de l'exemple est décodé (après correction
  de son SAM Type) ;
- aller-retour signature → pages → vérification ; formats mal formés refusés (longueur non
  multiple de 25, plus de 4 messages, mauvais SAM Type) ;
- le détecteur : Link d'une autre autorité refusé, Link hors validité refusé, position modifiée
  refusée, **rejeu accepté dans la période et refusé après**, tolérance d'horloge, usurpateur
  sans authentification, autre DET signalé, paquets malformés.

**Le banc** :
- `emetteur --mode drip` : le même drone (même trajectoire, même calendrier) authentifié par
  DRIP. Le créneau « bloc » porte Basic ID + Location + Wrapper étendu ; les autres créneaux,
  le Link. À 2 trames/s, c'est la configuration de la RFC pour le Wi-Fi ;
- `detecteur --drip` : il ne connaît à l'avance que la clé de l'autorité (HDA) et apprend celle
  du drone par le Link. Le détecteur TESLA, lui, reçoit à l'avance la clé ML-DSA du drone ;
- `couts` : le coût de calcul du détecteur, sans radio ;
- `campagnes.sh comparaison` : amorçage, octets, attaques, pour les deux schémas.

**Simplifications** (pour comparer à égalité avec TESLA, qui suppose aussi une clé connue) :
- un seul maillon de la chaîne de confiance (l'autorité est la racine) ;
- le DET est un identifiant de 16 octets, pas calculé à partir de la clé (RFC 9374) ;
- ni *Manifest*, ni correction d'erreurs Bluetooth 4 (le banc est en Wi-Fi) ;
- un paquet de position reçu avant le Link est oublié (`SansCle`), alors que la RFC recommande
  de le garder pour le vérifier plus tard (§3.1.1).

## 4. Mesures

Banc `mac80211_hwsim` dans la machine virtuelle Lima (Ubuntu, ARM64, 4 cœurs, Mac Apple
Silicon). TESLA à ses réglages de 2.3c (d = 2, intervalle 1 s) ; DRIP avec une validité de
120 s (la valeur de la RFC) et une tolérance d'horloge de 1 s.

### 4.1 Amorçage

5 essais par ligne ; le détecteur démarre à un instant tiré au hasard dans le cycle (celui de
l'ancrage pour TESLA, d'une seconde pour DRIP).

| Schéma | n (trames/s) | clé du drone obtenue : moyenne (min – max) | 1re position authentifiée : moyenne (min – max) |
|---|---|---|---|
| TESLA | 2 | 17,5 s (17,2 – 17,8) | 20,0 s (19,7 – 20,3) |
| TESLA | 4 | 5,8 s (5,6 – 5,9) | 8,2 s (7,9 – 8,6) |
| DRIP | 2 | 0,5 s (0,2 – 0,8) | 1,0 s (0,7 – 1,3) |
| DRIP | 4 | 0,1 s (0,0 – 0,2) | 0,6 s (0,3 – 1,0) |

TESLA retrouve les valeurs de 2.3c (17/(n − 1) + 2,5 s, avec la tête : 18/(n − 1) + 2,5 s).
DRIP n'a qu'**une trame** à recevoir (le Link), puis vérifie chaque position dès sa réception :
il n'attend ni les 18 fragments d'un ancrage de 2,5 Ko, ni la révélation d'une clé.

### 4.2 Octets émis

20 s d'émission, octets des trames 802.11 (sans radiotap). Référence sans authentification
(2.3c.4) : 109 octets par trame.

| Schéma | n (trames/s) | Octets/s | Taille par trame |
|---|---|---|---|
| TESLA | 2 | 438 | bloc 159, fragment 284 |
| DRIP | 2 | 468 | position 234, Link 234 |
| TESLA | 4 | 996 | idem |
| DRIP | 4 | 936 | idem |

- **À cadence égale, les débits sont du même ordre.** La trame de position DRIP est plus
  lourde (+ 125 octets : 5 pages de Wrapper, contre + 50 pour le bloc TESLA), mais son Link
  (7 pages) est plus léger qu'un fragment d'ancrage TESLA (7 pages aussi, plus le Basic ID et la
  Location).
- **Ce qui est obligatoire diffère.** La RFC n'exige le Link qu'une fois par minute (§6.3) :
  DRIP descend alors à environ 238 octets/s pour une position authentifiée par seconde. TESLA ne
  peut pas espacer autant son ancrage sans allonger d'autant l'amorçage d'un détecteur qui
  arrive. En régime établi, en revanche, le bloc TESLA (+ 50 o) coûte 2,5 fois moins qu'un
  Wrapper (+ 125 o).

### 4.3 Attaques

Chaque schéma à sa cadence de référence (TESLA 4 trames/s, DRIP 2 trames/s, soit une position
authentifiée par seconde dans les deux cas). 2 essais par ligne, identiques à chaque fois.
L'attaquant émet depuis sa propre radio (wlan2) ; le bilan du détecteur sépare les sources.

| Attaque | Schéma | positions du drone authentifiées | positions de l'attaquant **authentifiées** | refusées | sans authentification |
|---|---|---|---|---|---|
| usurpateur (même identifiant, positions décalées de 1 km, sans authentification) | TESLA | 32 | 0 | 0 | 160 |
| | DRIP | 39 | 0 | 0 | 160 |
| falsification (position modifiée, réémise aussitôt) | TESLA | 32 | 0 | 32 | 0 |
| | DRIP | 39 | 0 | 39 | 0 |
| rejeu à 3 s | TESLA | 32 | **0** | 34 | 0 |
| | DRIP | 39 | **37** | 0 | 0 |
| rejeu à 60 s (vol de 100 s) | TESLA | 92 | **0** | 40 | 0 |
| | DRIP | 99 | **40** | 0 | 0 |

- **Usurpation et falsification : même résultat.** Les deux schémas signalent l'usurpateur comme
  non authentifié, et refusent toutes les positions falsifiées.
- **Rejeu : DRIP accepte tout, TESLA rien.** Avec DRIP, l'attaquant fait authentifier 37
  positions vieilles de 3 s, puis 40 positions vieilles d'**une minute** : l'observateur voit,
  marquée comme authentique, une position où le drone n'est plus. C'est la limite assumée par la
  RFC (§9.1), sans rien de propre à notre implémentation. TESLA refuse tout rejeu de plus de
  d × T = 2 s (`trop_tard`), sans aide de l'observateur.
- **Le relais rapide** (moins de 2 s) passe dans les deux schémas : c'est la limite connue de
  TESLA (2.3c.3), et DRIP l'accepte a fortiori.
- Les 39 positions DRIP contre 32 TESLA en 40 s, c'est l'amorçage (§4.1).

### 4.4 Coût de calcul du détecteur

`couts` (sans radio), 5 exécutions, machine virtuelle ARM64 sur Mac Apple Silicon.
Ed25519 avec ses tables précalculées (option `fast`), soit le meilleur cas de DRIP.

| | TESLA | DRIP |
|---|---|---|
| Une position vérifiée (décodage compris) | **0,53 à 0,61 µs** | **33 à 36 µs** |
| Amorçage, une fois par vol | ML-DSA-44 : 22 à 24 µs | Link Ed25519 : 32 à 36 µs |

- **Par position, DRIP coûte environ 60 fois plus** : une vérification de signature
  (multiplications sur courbe elliptique) contre quelques hachages pour TESLA.
- **L'amorçage coûte autant** : la vérification ML-DSA est même un peu plus rapide qu'une
  vérification Ed25519.
- Ces chiffres sont ceux d'un processeur de bureau. Sur un microcontrôleur comme
  l'ESP32-C5, les deux seraient bien plus lents, et l'écart par position pèserait davantage. Non
  mesuré, faute de carte.
- **Conséquence pour le déni de service** : chaque fausse signature reçue coûte une
  vérification à un détecteur DRIP. 1 000 faux paquets par seconde occuperaient ici 3,5 % d'un
  cœur ; sur un microcontrôleur, bien plus (non mesuré). TESLA n'a pas ce coût par paquet, mais
  il a son propre point faible : la mémoire de l'amorçage (2.3c.4 à 2.3c.6).

## 5. La comparaison, point par point

| Critère | TESLA + ancrage ML-DSA (ce projet) | DRIP (RFC 9575) |
|---|---|---|
| Résiste à un ordinateur quantique | **oui** (ML-DSA-44, hachages) | **non** : Ed25519 et ECDSA sont cassés par l'algorithme de Shor, Links compris |
| Rejeu | **refusé au-delà de d × T = 2 s** | **accepté pendant la validité** (2 à 5 min) ; l'observateur doit comparer à ce qu'il voit |
| 1re position authentifiée | 8 s (n = 4), 20 s (n = 2) | **moins d'1 s** |
| Débit (1 position authentifiée par seconde) | ≈ 1 Ko/s à n = 4 | ≈ 0,5 Ko/s à n = 2, ≈ 0,24 Ko/s avec un Link par minute |
| Calcul par position | **≈ 0,6 µs** | ≈ 35 µs |
| Horloge du détecteur | à **moins d'une seconde** près (d × T moins le délai de transmission) | à **quelques minutes** près |
| Mémoire et déni de service | réserve d'amorçage : bloquée par un attaquant qui émet plus de 8 trames/s cohérentes (2.3c.6) | rien à garder ; mais chaque faux paquet coûte une vérification de signature |
| Paquet perdu | la position attend sa clé, révélée 2 s plus tard (une clé perdue se recalcule) | chaque paquet se vérifie seul |
| Confiance | clé ML-DSA du drone connue à l'avance | chaîne de Links jusqu'à un registre ; cache et DNS |
| Normalisation | aucune (type privé 0xA) | RFC de l'IETF, SAM Types enregistrés |

**Ce que chacun fait mieux** : DRIP est plus rapide à l'amorçage, plus tolérant sur l'horloge,
s'appuie sur une infrastructure d'enregistrement, et il est normalisé. Notre construction résiste
au quantique, refuse le rejeu, et coûte presque rien à vérifier en régime établi.

## 6. Une DRIP post-quantique ?

La première idée serait de garder DRIP en changeant seulement d'algorithme de signature. Le
format ne le permet pas : le champ de signature fait **64 octets fixes**, et une charge ne peut
pas dépasser **201 octets**. Même en rendant le champ variable, il resterait au plus
201 − (1 + 4 + 4 + 16) = **176 octets** pour la signature d'un Wrapper étendu.

| Signature | Statut | Signature | Clé publique | Tient en 176 o ? |
|---|---|---|---|---|
| ML-DSA-44 | normalisée (FIPS 204) | 2 420 o | 1 312 o | non |
| Falcon-512 | en cours de normalisation (FN-DSA) | 666 o | 897 o | non |
| SLH-DSA-128s | normalisée (FIPS 205) | 7 856 o | 32 o | non |
| MAYO-2 | candidat NIST, 3e tour | 186 o (paramètres du 2e tour ; 216 o proposés pour le 3e) | 4 912 o | non |
| SQIsign NIST-I | candidat NIST, 3e tour | 200 o (148 o au 2e tour) | 83 o | non |
| UOV (variantes de niveau I) | candidat NIST, 3e tour | 96 à 128 o | 43 à 272 Ko | **oui**, mais la clé ne tient pas dans un Link |

Sources pour les candidats (secondaires, à confirmer dans les dossiers de soumission) :
[spécification SQIsign du 1er septembre 2026](https://sqisign.org/spec/sqisign-20260901.pdf),
[présentation MAYO au NIST, 2025](https://csrc.nist.gov/csrc/media/presentations/2025/mayo/mayo-beullens_1.4_.pdf),
[comparaison de Cloudflare](https://blog.cloudflare.com/another-look-at-pq-signatures/),
[arXiv 2609.24689](https://arxiv.org/pdf/2609.24689),
[page du 2e tour au NIST](https://csrc.nist.gov/projects/pqc-dig-sig/round-2-additional-signatures).

**Aucune signature post-quantique normalisée ne tient dans un message DRIP.** Seul UOV tiendrait,
avec une clé publique de dizaines de Ko qu'aucun Link (32 octets de clé) ne peut transporter : il
faudrait la pré-installer, ou la chercher par DNS. Et la signature de chaque paquet resterait
2 à 4 fois plus longue qu'Ed25519. Le Link pose le même problème : il transporte la clé de
l'enfant (32 octets) et la signature du parent (64 octets).

**Ce que suggère la comparaison** : les deux approches se complètent.
- Notre **bloc TESLA (27 octets)** tient dans un *Frame* DRIP (111 octets de données, types
  expérimentaux 0xF0 à 0xFF) : c'était l'option « brouillon de format Frame » de la feuille de
  route.
- L'**ancrage ML-DSA** (2,5 Ko) ne tient dans aucun format DRIP, et c'est lui qui cause la
  lenteur d'amorçage et le déni de service des 2.3c.4 à 2.3c.6. Le mécanisme de **registre et de
  DNS** de DRIP pourrait le distribuer **hors radio**, comme il distribue déjà les clés : un
  détecteur connecté le récupérerait avant ou pendant l'observation, et la radio ne porterait
  plus que les blocs TESLA. L'amorçage par radio resterait un secours pour les détecteurs sans
  réseau.

## 7. Limites de cette comparaison

- **Un seul maillon de confiance** : la vraie chaîne DRIP compte jusqu'à 4 Links (racine, RAA,
  HDA, drone), envoyés de 1 fois par minute à 1 fois toutes les 5 minutes (§6.3). Un détecteur
  qui ne connaît que la racine attendrait plus longtemps que notre 0,5 s, selon le calendrier
  des Links.
- **Pas de Manifest** : sur Bluetooth 4, DRIP utilise des Manifests, plus économes que les
  Wrappers. Le banc est en Wi-Fi.
- **Machine de bureau** : les coûts de calcul (§4.4) ne disent rien des valeurs absolues sur un
  microcontrôleur.
- **Radios simulées** : sans perte. Avec des pertes, DRIP perd la position du paquet perdu ;
  TESLA aussi, mais une clé perdue se recalcule à partir de la suivante.
- **Les rejeux** sont mesurés sans l'observateur humain que la RFC suppose (§6.4.2). Avec lui,
  un rejeu à 60 s serait peut-être repéré à l'œil ; un rejeu à 3 s, sans doute pas.

## 8. Option : l'ancrage distribué hors radio

Fait le 8 décembre 2026, à la suite de la §6 : **et si l'ancrage ML-DSA n'avait pas à passer
par la radio ?** Le drone le dépose dans un registre au décollage, le détecteur le récupère
avant ou pendant l'observation, et la radio ne porte plus que les blocs TESLA.

**Ce qui a été ajouté** (tests écrits d'abord, vus en échec à la compilation) :
- `Detecteur::avec_ancrage` (`rid-auth`) : vérifie la signature ML-DSA de l'ancrage reçu hors
  radio, puis passe aussitôt en vérification ; les fragments reçus par radio sont ensuite
  ignorés. 3 tests : positions authentifiées sans aucun fragment (la 1re dès le bloc de
  l'intervalle 3, d = 2) ; ancrage signé par un autre refusé ; 7 faux ancrages complets envoyés
  avant le vol sans aucun effet ;
- sur le banc, un fichier joue le registre : `emetteur --registre` y dépose l'ancrage,
  `detecteur --registre` le lit avant d'écouter, et `emetteur --sans-fragments` n'émet plus que
  les trames bloc (`Calendrier::sans_ancrage`). 2 tests ;
- `campagnes.sh registre`.

**Mesures** (5 essais, détecteur démarré au hasard dans la seconde) :

| Configuration | 1re position authentifiée : moyenne (min – max) | Octets/s |
|---|---|---|
| TESLA, ancrage par radio, 4 trames/s (§4.1) | 8,2 s (7,9 – 8,6) | 996 |
| TESLA, **ancrage du registre**, drone à 4 trames/s | **2,5 s** (2,3 – 2,7) | 996 |
| TESLA, **ancrage du registre**, drone sans fragments (1 trame/s) | **2,7 s** (2,4 – 2,9) | **159** |
| DRIP, 2 trames/s (§4.1) | 1,0 s (0,7 – 1,3) | 468 (238 avec un Link par minute) |

Contre l'attaque la plus forte de 2.3c.6 (fausses têtes nourries, 50 faux fragments par
seconde, 2 essais), un détecteur qui a l'ancrage du registre authentifie **38 positions sur
40 s, comme sans attaque** (les 2 dernières attendent leur clé). Sans le registre, il n'en
authentifiait aucune.

Ce que disent ces chiffres :
- **La prévision tient** : sans ancrage à recevoir, il ne reste que l'attente de la prochaine
  trame bloc (moins d'une seconde) et la révélation de sa clé (d = 2 s), soit 2 à 3 s.
- **L'écart avec DRIP tombe de 8 à environ 2 secondes**, et ce qui reste est propre à TESLA :
  le délai de révélation, qu'on ne peut pas descendre sous 2 intervalles (RFC 4082, §3.6). Avec
  des intervalles plus courts (0,5 s), il passerait vers 1 à 1,5 s, au prix de deux blocs par
  seconde.
- **Le débit devient le plus faible des trois** : 159 octets/s pour une position authentifiée
  par seconde (le bloc TESLA ajoute 50 octets à la trame ordinaire de 109), contre 238 pour DRIP
  au minimum.
- **Le déni de service de l'amorçage disparaît** : il n'y a plus de réserve à saturer.

**Ce que cela suppose** :
- **un réseau au décollage** : l'ancrage est propre à chaque vol (K₀, T₀, N) ; le drone ou son
  télépilote doit le déposer avant de voler. C'est déjà le cas pour le Remote ID « réseau » et
  les services de gestion du trafic (UTM), et DRIP prévoit des registres consultables par DNS ;
- **un réseau chez l'observateur, au moins une fois** : pour récupérer l'ancrage. Sans réseau,
  l'amorçage par radio (2.3c) reste le secours : un drone peut garder ses fragments, et les deux
  modes coexistent (1re ligne du tableau) ;
- **un registre à qui l'on n'a pas à faire confiance** : l'ancrage est signé par le drone en
  ML-DSA. Un registre malveillant ou compromis peut le retenir (déni de service), mais pas le
  falsifier. Et par le réseau, la taille des objets post-quantiques ne pose plus de problème :
  le registre pourrait aussi distribuer la clé publique ML-DSA du drone, attestée par une
  autorité avec une signature post-quantique, ce que ne permet pas le Link de DRIP (§6).

## 9. Option : le brouillon « bloc TESLA dans un Frame DRIP »

Fait le 8 décembre 2026 : [`brouillon/draft-drip-tesla-frame-00.md`](brouillon/draft-drip-tesla-frame-00.md),
en anglais (langue de l'IETF), au format kramdown-rfc. Statut visé : *Experimental*.

**Ce qu'a changé la relecture de la RFC** : la §6 supposait que le bloc TESLA (32 octets, 2
pages) se glisserait tel quel dans un *Frame*. Ce n'est pas le cas : un *Frame* utilise la
structure signée de la §4.1, et l'observateur **doit** en vérifier la signature (§4.5). Il
coûte donc toujours 90 octets (VNB, VNA, Frame Type, DET, signature Ed25519). Le choix fait :
une construction **hybride**, conforme à la RFC telle quelle, plutôt qu'une extension sans
signature qui toucherait au registre des SAM Types (géré par l'OACI pour l'ASTM).

**Le format** (Frame Type 0xF0, le premier de la plage expérimentale) :

```text
  Frame Type 0xF0 | bloc TESLA (31 o) | empreinte des messages couverts (8 o)
```

- L'**empreinte** des messages couverts (Basic ID et Location, rangés par Message Type comme
  pour le Wrapper étendu) est celle des Manifests (cSHAKE128, 64 bits, §4.4.3). La signature
  Ed25519 couvre ainsi la position, comme un Wrapper étendu. Sans elle, un observateur DRIP
  n'aurait rien appris de la position : la signature n'aurait couvert que l'étiquette TESLA,
  qu'il ne sait pas vérifier.
- **129 octets, 6 pages**, soit 259 octets par trame : plus qu'un Wrapper étendu (234) et que
  le type privé de 2.3c (159). C'est le prix de la double couche.
- **Trois niveaux d'observateur** : celui qui ne connaît que la RFC 9575 vérifie la signature
  (il sait seulement que le drone émet) ; celui qui connaît le Frame Type 0xF0 authentifie la
  position classiquement ; celui qui a l'ancrage ML-DSA du registre (§8) l'authentifie aussi par
  TESLA, ce qui résiste au quantique et refuse le rejeu au-delà de 2 s.

**Ce qui a été construit** (tests écrits d'abord et vus en échec, à la compilation ou à
l'exécution) :
- `rid-drip` : le *Frame* générique (`signer_frame`, `verifier_frame`), 7 tests. Un test a
  fait changer le code : un Wrapper présenté comme Frame était signalé « format » au lieu de
  « SAM Type » ; le SAM Type est maintenant contrôlé en premier ;
- `rid-hybride` (nouvelle bibliothèque `no_std`) : cSHAKE128 écrit sur la permutation Keccak
  (`sha3` 0.11 ne le fournit plus), vérifié contre les deux exemples de la NIST SP 800-185 et
  contre SHAKE128 ; le paquet hybride et sa vérification. 13 tests, dont :
  - le vol complet (les deux couches authentifient les intervalles 1 à 8) ;
  - le rejeu à 3 s, accepté par la couche DRIP et refusé par TESLA (`TropTard`) ;
  - le **faussaire quantique** : un attaquant qui a la clé privée Ed25519 signe une fausse
    position ; la couche DRIP l'accepte, TESLA la refuse quand K₅ est révélée
    (`EtiquetteInvalide`). En écrivant ce test, une attente était fausse : le faux bloc recopie
    la clé K₃, déjà publique, qui authentifie donc légitimement l'intervalle 3 ;
  - les vecteurs de l'annexe A du brouillon, **relus dans le brouillon lui-même** et comparés
    aux octets produits : brouillon et code ne peuvent pas diverger sans qu'un test échoue.

**Limites** :
- le format hybride n'a pas été passé sur le banc : ses tailles sont calculées, ses coûts se
  déduisent de la §4.4 (une vérification Ed25519 plus une vérification TESLA) ;
- le brouillon n'a pas été mis en forme : `kramdown-rfc` et `xml2rfc` ne sont pas installés.
  Pour le faire : `gem install kramdown-rfc` et `pip install xml2rfc`, puis
  `kdrfc brouillon/draft-drip-tesla-frame-00.md` ;
- l'auteur est laissé à « TBD », et le nom du fichier devra porter celui de l'auteur pour une
  soumission individuelle (`draft-<nom>-drip-tesla-frame-00`) ;
- le lien entre la clé publique ML-DSA et le DET est renvoyé au registre : le brouillon dit
  qu'il doit être post-quantique, mais ne le spécifie pas.

## Vérifications

- `rid-drip` : 26 tests (vecteurs et formats 8, détecteur 11, Frame 7), clippy sans avertissement,
  `cargo fmt`. Compile sans std pour `riscv32imac-unknown-none-elf` et `thumbv7em-none-eabihf`.
- `banc` : 19 tests (dont 3 pour DRIP et 2 pour le registre), clippy sans avertissement,
  `cargo fmt` ; campagnes `comparaison` et `registre` ci-dessus.
- `rid-auth` : 20 tests (dont 3 pour l'ancrage hors radio), clippy sans avertissement,
  `cargo fmt`. Compile sans std pour `riscv32imac-unknown-none-elf` et `thumbv7em-none-eabihf`.

**Reproduire** (dans la machine virtuelle, après `cargo build --release` dans `banc` et
`sudo bash phase2-remoteid/banc/preparer.sh`) :

```bash
bash phase2-remoteid/banc/campagnes.sh comparaison   # environ 25 minutes
bash phase2-remoteid/banc/campagnes.sh registre      # environ 5 minutes
$CARGO_TARGET_DIR/release/couts                      # coûts de calcul, sans radio
```

Mesures hors du dépôt, dans la machine virtuelle : `~/banc-rid/mesures/comparaison-*.csv` et
`registre-*.csv`.

- `rid-hybride` : 13 tests (cSHAKE128 4, paquet hybride 8, vecteurs du brouillon 1), clippy
  sans avertissement, `cargo fmt`. Compile sans std pour les deux mêmes cibles.

## Reste à faire

- Les deux options retenues sont faites : l'ancrage hors radio (§8) et le brouillon (§9).
- Si le brouillon doit être soumis : le mettre en forme (`kdrfc`), choisir l'auteur et le nom,
  et, en amont, signaler les 4 écarts de la RFC 9575 (§2) comme errata.
- Écartés le 8 décembre 2026 : la preuve formelle du protocole (Tamarin) et les mesures sur
  une vraie carte (ESP32-C5).

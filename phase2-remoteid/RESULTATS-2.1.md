# Étape 2.1 : ce que disent les sources

Étape réalisée le 6 décembre 2026. But : vérifier, avant d'écrire du code, les tailles et cadences
sur lesquelles repose la construction de la phase 2 (README, §9), et voir comment les systèmes
existants (DRIP, Galileo OSNMA) ont réglé le même problème.

**Résultat en une phrase** : la construction tient. Les mesures TESLA d'un intervalle (≈ 27 octets)
entrent dans **2 pages** d'authentification, alors que l'authentification classique de l'IETF (DRIP,
Ed25519) en demande **5 à 9**. Le point dur est l'**ancrage ML-DSA** (≈ 2,5 à 3,8 Ko), qui doit être
diffusé en morceaux sur une à plusieurs dizaines de secondes.

---

## 1. Le message d'authentification Remote ID

Source : l'en-tête de la bibliothèque de référence
[`opendroneid-core-c`](https://github.com/opendroneid/opendroneid-core-c/blob/master/libopendroneid/opendroneid.h)
(branche `master`), qui implémente ASTM F3411. La norme elle-même est payante : on ne l'a pas lue.

| Élément | Valeur | Ce que ça implique pour nous |
|---|---|---|
| Taille d'un message Remote ID | **25 octets** | l'unité de base, tous types confondus |
| Page 0 d'authentification | en-tête + `LastPageIndex`, `Length`, `Timestamp` (4 octets) + **17 octets** de données | la page 0 porte déjà un horodatage |
| Pages 1 à 15 | en-tête + **23 octets** de données | |
| Nombre de pages | 16 au maximum (F3411-22a) | |
| Longueur totale des données | champ `Length` sur 1 octet ⇒ **255 octets au maximum** | un message d'authentification ne peut **jamais** porter une signature ML-DSA |
| Horodatage | secondes (*à confirmer*) depuis le **1ᵉʳ janvier 2019, 00:00 UTC** | |
| Paquet de messages (*message pack*) | **9 messages** au maximum | sur Wi-Fi et Bluetooth 5 |
| Types d'authentification | 0 aucun, 1 signature de l'identifiant, 2 de l'opérateur, 3 d'un ensemble de messages, 4 Remote ID réseau, **5 « méthode spécifique »**, 6 à 9 réservés, **0xA à 0xF usage privé** | TESLA passe par le type 5 (via DRIP) ou un type privé |

Calcul utile : 2 pages = 17 + 23 = **40 octets** de données ; 9 pages = 17 + 8 × 23 = 201 octets.

## 2. Les cadences d'émission

Source : [RFC 9575](https://www.rfc-editor.org/rfc/rfc9575.html), §6, qui résume les exigences de
F3411. Les textes réglementaires (FAA, Union européenne, France) n'ont **pas pu être lus**
directement (sites bloqués ou texte tronqué) : voir les points ouverts.

| Quoi | Cadence |
|---|---|
| Messages « dynamiques » (position, vitesse) | au moins **1 fois par seconde** |
| Messages « statiques », dont l'authentification | au moins **toutes les 3 secondes** |
| Paquets de messages (Wi-Fi, Bluetooth 5) | **1 par seconde** |
| Bluetooth 4 (*legacy*) | un seul message de 25 octets par annonce, pas de correction d'erreurs native |

L'autorité de l'aviation civile américaine impose d'émettre **à la fois** en Bluetooth 4 et en
Bluetooth 5 (RFC 9575, §2.2).

**Conséquence** : un intervalle TESLA d'**1 seconde** colle à la cadence de la position, qui est la
donnée qu'on veut le plus authentifier.

## 3. Ce que fait déjà l'IETF : DRIP (RFC 9575, juin 2024)

DRIP ajoute une authentification **par signature** au Remote ID, transportée dans le type 5. Elle
définit quatre formats :

| Format | Rôle | Taille |
|---|---|---|
| *Link* | prouve que l'identité du drone est enregistrée (certificat) | 136 octets ≈ 7 pages |
| *Wrapper* | signe jusqu'à 4 messages Remote ID | 88 + 25 par message, ≈ 5 à 9 pages |
| *Manifest* | signe des empreintes de 8 octets des messages précédents | ≈ 6 à 9 pages |
| *Frame* | **format extensible**, types expérimentaux réservés, aucun défini en 2024 | 1 octet de type + jusqu'à 111 octets |

Points importants :
- la signature fait **64 octets**, dans un champ de taille fixe (algorithme choisi par l'identité du
  drone : EdDSA ou ECDSA). **Une signature post-quantique ne rentre pas dans ce format** ;
- la protection contre le rejeu est une **fenêtre de validité** (environ 2 minutes, RFC 9575 §3.2.4.3) ;
- la RFC impose que les données d'authentification tiennent en **9 pages** et `Length ≤ 201`, à
  cause du Bluetooth 5 ;
- **ni TESLA, ni la cryptographie post-quantique ne sont mentionnés** dans les parties lues.

**Conséquence** : le format *Frame* expérimental est la porte d'entrée naturelle pour TESLA, si on
veut un jour proposer le schéma au groupe DRIP.

## 4. TESLA (RFC 4082)

Source : [RFC 4082](https://www.rfc-editor.org/rfc/rfc4082.html), lue en entier.

- **Chaîne** : K_i = F(K_{i+1}). La clé du MAC n'est **pas** K_i mais K'_i = F'(K_i), une deuxième
  fonction : utiliser la même clé pour la chaîne et pour le MAC « peut affaiblir » le schéma (§3.4).
  *Correction appliquée au README : on dérive K'_i.*
- **Condition de sécurité** (§3.5) : à l'arrivée d'un paquet de l'intervalle i, le récepteur calcule
  le plus grand intervalle x où l'émetteur peut déjà se trouver (son heure + la borne d'écart
  d'horloge D_t). Le paquet n'est accepté que si **x < i + d**. Sinon il est jeté.
- **Délai de révélation** (§3.6) : d = ⌈2m / T_int⌉ + 1, où m borne le délai de transmission.
  **d = 1 ne marche jamais**, il faut d ≥ 2. Pour une radio en vue directe, m est négligeable devant
  1 s : **d = 2** est le minimum.
- **Amorçage** (§3.3) : le récepteur doit avoir une clé authentifiée (K₀, signée), T₀, T_int, la
  longueur de la chaîne N et d. La RFC ne fixe aucun format : c'est à nous de le définir.
- **Pertes** : une clé reçue plus tard permet de recalculer toutes les clés manquantes.
- **Fin du flux** : les derniers messages ne sont vérifiables que si l'émetteur envoie encore d
  intervalles de clés après le dernier message.
- **Déni de service** : le récepteur doit garder les messages en mémoire avant de pouvoir les
  vérifier. Parades : refuser une clé déjà vue, refuser un indice de clé trop en arrière (« test de
  désordre raisonnable »), limiter la mémoire par émetteur.
- **Horloge** : la RFC appelle la vérification du temps « de loin le point le plus délicat » (§5).
- La RFC ne fixe **aucune taille** de clé ou de MAC.

## 5. Le précédent : Galileo OSNMA

Sources : *OSNMA SIS ICD*, version 1.1 (octobre 2023), et *OSNMA Receiver Guidelines*, version 1.3
(janvier 2024), publiés par le [Galileo Service Centre](https://www.gsc-europa.eu/electronic-library/programme-reference-documents).
Service opérationnel depuis le 24 juillet 2025.

| Paramètre | OSNMA | Notre choix de départ |
|---|---|---|
| Hachage de la chaîne | SHA-256 ou SHA3-256 | SHA-256 (ou SHAKE, déjà utilisé par ML-DSA) |
| Fonction MAC | HMAC-SHA-256 ou CMAC-AES | HMAC-SHA-256 |
| Taille des clés | 96 à 256 bits | **128 bits** |
| Taille des étiquettes (MAC tronqués) | **20 à 40 bits**, avec cumul de plusieurs étiquettes pour atteindre une longueur minimale | **80 bits** (10 octets) au départ ; cumul possible plus tard |
| Signature de la racine | **ECDSA P-256 ou P-521** (non post-quantique) | **ML-DSA-44** |
| Distribution des clés publiques | arbre de Merkle, racine installée **une fois** dans le récepteur | à décider (voir §6) |
| Débit | 40 bits par page, 600 bits toutes les 30 s | 40 octets par seconde (2 pages) |
| Délai de révélation | plus de 30 s | 2 s |
| Synchronisation exigée du récepteur | **T_L = 30 s** (écart B < T_L / 2) | ≈ 1 s |

**Ce qu'on en retient** :
- TESLA protège déjà un système critique, avec des étiquettes **bien plus courtes** que les nôtres ;
- la racine d'OSNMA est signée en ECDSA : **elle aussi devra migrer vers le post-quantique**, et
  aucune déclaration à ce sujet n'a été trouvée. Notre schéma est en somme « OSNMA avec une ancre
  post-quantique » ;
- OSNMA installe une racine de confiance **une seule fois** dans le récepteur. On peut faire pareil
  avec la clé publique ML-DSA, ce qui réduit l'ancrage à diffuser.

## 5 bis. Le format français : le signalement électronique

Source : [arrêté du 27 décembre 2019 définissant les caractéristiques techniques des dispositifs de
signalement électronique et lumineux des aéronefs circulant sans personne à bord](https://www.legifrance.gouv.fr/jorf/id/JORFTEXT000039685188)
(NOR ECOI1934044A, JO du 29 décembre 2019, version initiale ; en vigueur 6 mois après publication).
C'est un format **distinct** de F3411, plus simple.

| Élément | Ce que dit l'arrêté |
|---|---|
| Support | Wi-Fi 2,4 GHz, **trame beacon**, élément « propre au fournisseur » : ID 0xDD, OUI 0x6A5C35, type 0x01 (art. 2 et annexe III) |
| Taille maximale de la charge utile | **251 octets** (annexe III) |
| Périodicité | soit le rythme beacon standard (100 TU ≈ 0,1 s) si le dispositif est intégré au drone, soit sur le canal 6 : **au plus 3 s ou 30 m** entre deux envois (art. 2) |
| Champs (codage TLV : type, longueur, valeur) | version (1 o), identifiant unique (30 o : trigramme constructeur, modèle, numéro de série) ou numéro CTA-2063, position courante (latitude 4 o, longitude 4 o, hauteur ou altitude 2 o), point de décollage (8 o), vitesse sol (1 o, m/s), route (2 o, degrés) |
| Coordonnées | degrés décimaux × 10⁵, entier signé sur 4 octets |
| Horodatage | **aucun champ** (la base de temps UTC est citée, mais rien n'est transmis) |
| Sécurité | le message « **n'est pas chiffré** » (art. 2, I.2) ; **aucune signature, aucun MAC**. La seule protection est réglementaire : les réglages ne doivent pas être modifiables « par un tiers » (art. 1) |

**Ce qu'on en retient** :
- le format français est **encore plus exposé** que F3411 : pas d'authentification prévue du tout,
  et pas même d'horodatage, donc **un rejeu est indiscernable** d'une émission réelle ;
- en revanche, il a de la place : les champs obligatoires occupent environ 70 octets sur 251 (en comptant 2 octets
  d'en-tête par champ TLV, à confirmer dans l'annexe III). Un
  champ TLV supplémentaire de 29 octets (type, longueur, 27 octets TESLA) y tiendrait **dans la
  même trame**, sans découpage en pages. C'est une modification du format, donc hors du cadre de
  l'arrêté actuel : à présenter comme une proposition ;
- avec un envoi toutes les 3 s, l'intervalle TESLA serait de 3 s et le délai d'authentification de
  6 s (d = 2).

## 6. Le budget, recalculé

**Par intervalle (1 s)**, dans un paquet Wi-Fi / Bluetooth 5 :

| Champ | Octets |
|---|---|
| Type de format (comme le *SAM Type* de DRIP) | 1 |
| Étiquette : HMAC tronqué | 10 |
| Clé révélée K_{i−2} | 16 |
| **Total** | **27**, soit 2 pages (40 octets disponibles) |

Pour comparaison, un *Wrapper* DRIP qui signe la position en Ed25519 coûte 1 + 88 + 25 = 114 octets,
soit 6 pages.

**Ancrage ML-DSA-44**, découpé en messages d'authentification de 201 octets (9 pages) :

| Variante | Contenu | Taille | Messages | Durée d'un cycle à 1 message/s |
|---|---|---|---|---|
| Clé publique diffusée | K₀, T₀, T_int, N, d (~40 o) + clé publique (1 312 o) + signature (2 420 o) | ≈ 3,8 Ko | 19 | ≈ 19 s |
| Clé publique pré-installée (comme OSNMA) | paramètres + empreinte de la clé (~72 o) + signature (2 420 o) | ≈ 2,5 Ko | 13 | ≈ 13 s |

À la cadence minimale des messages statiques (1 toutes les 3 s), ces durées triplent (≈ 40 à 60 s).

## 7. Décisions et corrections

1. **Intervalle 1 s, délai d = 2** : confirmés par la cadence de F3411 et la règle de RFC 4082.
2. **Clé de MAC dérivée** : K'_i = F'(K_i), avec F' différente de F (RFC 4082, §3.4).
3. **Format** : un type privé (0xA) pour le banc, un *Frame* DRIP expérimental si on vise un jour
   une proposition à l'IETF.
4. **Ancrage** : variante « clé publique pré-installée » par défaut ; variante hybride
   Ed25519 + ML-DSA gardée en option pour une vérification immédiate.
5. **Bluetooth 4** : 25 octets par annonce, sans correction d'erreurs. On s'en tient au Wi-Fi et au
   Bluetooth 5 pour le banc.

## 8. Points ouverts

- **Textes réglementaires non lus** : 14 CFR Part 89 (FAA, site bloqué), annexe partie 6 du
  règlement (UE) 2019/945 (texte tronqué). Les cadences F3411 ci-dessus viennent de la RFC 9575,
  source secondaire. L'arrêté français, lui, a été lu (§5 bis).
- **Arrêté français** : vérifier sur Légifrance s'il existe une version consolidée postérieure à la
  version initiale, et à quels drones il s'applique encore depuis les règlements européens (le seuil
  de masse n'est pas dans l'arrêté mais dans le code des postes, art. L. 34-9-2 et R. 20-29-2 à
  R. 20-29-4).
- **Format français** : faut-il que le banc le couvre aussi ? DroneSim l'émet déjà.
- **ASTM F3411-22a** non lue (payante) : unité de l'horodatage de la page 0 à confirmer.
- **Sections 9 et suivantes de la RFC 9575** lues seulement en résumé.
- **Bluetooth 4** : faut-il aussi y porter l'authentification ? DRIP le fait, avec une correction
  d'erreurs supplémentaire.
- **Longueur des étiquettes** : 80 bits par message, ou 32 bits cumulés sur plusieurs messages comme
  OSNMA. À trancher à l'étape 2.2 avec le simulateur.

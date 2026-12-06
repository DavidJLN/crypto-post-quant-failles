# Étape 2.3 : consolider la bibliothèque, puis le banc virtuel

Étape commencée le 6 décembre 2026. Elle est découpée en trois :

| Partie | Contenu | Statut |
|---|---|---|
| 2.3a | Deux améliorations de `tesla-rid` tirées du simulateur : alarme d'horloge, points de reprise | ✅ |
| 2.3b | Temps constant de la comparaison des étiquettes sur la cible (cargo-checkct, ARM) | à faire |
| 2.3c | Banc virtuel : trames Wi-Fi réelles sur radios simulées (`mac80211_hwsim`) | à faire |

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

## Vérifications

- `tesla-rid` : 53 tests (chaîne 13, étiquettes 7, format 5, ancrage 7, protocole 21), clippy
  sans avertissement, `cargo fmt`. Compile sans std pour `riscv32imac-unknown-none-elf` et
  `thumbv7em-none-eabihf`.
- `simulateur` : 13 tests (aléa 5, scénarios 8), clippy sans avertissement.

## Reste à faire

- **2.3b** : cargo-checkct sur la comparaison des étiquettes, compilée pour ARM.
- **2.3c** : le banc virtuel `mac80211_hwsim`.
- **Lier l'identifiant** : vérifier que les messages authentifiés annoncent bien l'identifiant de
  l'ancrage (au décodage des messages F3411, en 2.3c).

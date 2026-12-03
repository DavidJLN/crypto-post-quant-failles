# Étape 2 : divisions matérielles dans ml-dsa (résultats)

Relancer : `wsl -e bash /mnt/c/Users/david/OneDrive/Bureau/Dev/rust-crypto/etape2-mldsa/chercher-divisions.sh`

Compilateur : rustc 1.100.1. Versions : `ml-dsa` 0.1.0-rc.2 (vulnérable) et 0.1.0-rc.3 (corrigée, PR #1144).
Les deux versions produisent la même signature (test `signe_puis_verifie`).

## Où apparaissent les divisions

| Fonction | Donnée divisée | vuln O3 | vuln Os | vuln Oz | fixed O3 | fixed Oz |
|---|---|:-:|:-:|:-:|:-:|:-:|
| `Decompose::decompose` (÷ 2γ₂) | **SECRÈTE** | – | – | **div / udiv** | – | – |
| `ntt` / `ntt_inverse` (`step_by(2*len)`) | publique (compteur de boucle) | div / udiv | div | – | – | – |
| `ShakeState::absorb`, `Shake*Reader::read` | publique (longueurs) | – | – | div / udiv | – | div / udiv |
| `Chunks*::size`, `step_by` (bibliothèque standard) | publique (longueurs) | – | div | div / udiv | – | div / udiv |

(x86_64 et aarch64 donnent les mêmes résultats.)

## Ce qu'on en retient

1. **La faille se reproduit**, mais seulement avec `opt-level = "z"` : `decompose` n'y est pas
   fondue dans son appelant et garde un `div`. On trouve deux exemplaires, un par valeur
   de 2γ₂ : 190464 (ML-DSA-44) et 523776 (ML-DSA-65/87).
   En O3/Os, avec ce compilateur, LLVM remplace la division par une multiplication.
   Une autre version de rustc, une autre cible ou un autre contexte d'inlining peut changer ça.
2. **Le correctif fonctionne** : `decompose` ne contient plus aucune division, quel que soit le réglage.
3. **Il y a des faux positifs** : la plupart des divisions portent sur des données **publiques**
   (tailles de tampon, pas de boucle). Le scanner doit pouvoir les classer
   (liste des fonctions publiques, ou suivi des secrets en phase 2).
   La PR #1144 a d'ailleurs aussi réécrit les boucles de la NTT, pour supprimer ces faux positifs.
4. **À examiner plus tard (phase 2)** : `decompose` contient toujours, même dans la version corrigée,
   `if r_plus - r0 == Q - 1 { ... }`, un test sur une donnée secrète.
   Il faut vérifier s'il devient un saut ou un `cmov` dans l'assembleur.

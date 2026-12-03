//! Étape 2 : "harness" pour la vraie crate ml-dsa.
//!
//! Ce fichier est partagé par deux projets :
//!   vuln/   -> compile avec ml-dsa 0.1.0-rc.2 (vulnérable : division matérielle)
//!   fixed/  -> compile avec ml-dsa 0.1.0-rc.3 (corrigée : réduction de Barrett)
//! Dans les deux cas, la crate s'appelle `ml_dsa` dans le code.
//!
//! Rappel : ml-dsa est GÉNÉRIQUE (le jeu de paramètres MlDsa44/65/87 est un type).
//! Tant que personne n'appelle `sign` avec un type concret, le compilateur ne
//! génère AUCUN code machine pour la signature. Ce fichier sert uniquement à
//! forcer cette génération ("monomorphisation"), pour pouvoir lire l'assembleur.

/// Écrit une fonction "harness" pour un jeu de paramètres donné.
///
/// `macro_rules!` est une MACRO : un modèle de code que le compilateur recopie
/// en remplaçant `$nom` et `$params`. Ça évite d'écrire 3 fois la même chose.
macro_rules! harness_sign {
    ($nom:ident, $params:ident) => {
        /// Signe `msg` avec la clé dérivée de `seed` (32 octets).
        /// Écrit la signature encodée dans `out` et renvoie sa longueur (0 en cas d'erreur).
        ///
        /// `#[unsafe(no_mangle)]` + `pub extern "C"` : la fonction est exportée,
        /// le compilateur doit donc générer son code même si personne ne l'appelle ici.
        #[unsafe(no_mangle)]
        pub extern "C" fn $nom(seed: &[u8; 32], msg: &[u8; 64], out: &mut [u8; 8192]) -> usize {
            use ml_dsa::{$params, Seed, SigningKey};

            // Seed = tableau de 32 octets (type `Array` de la crate hybrid-array).
            let seed = Seed::from(*seed);
            // La clé secrète : TOUT ce qui en dérive est une donnée SECRÈTE.
            let sk = SigningKey::<$params>::from_seed(&seed);

            // Signature déterministe (pas d'aléa), contexte vide.
            match sk.sign_deterministic(msg, &[]) {
                Ok(sig) => {
                    let enc = sig.encode();
                    out[..enc.len()].copy_from_slice(&enc);
                    enc.len()
                }
                Err(_) => 0,
            }
        }
    };
}

harness_sign!(harness_mldsa44_sign, MlDsa44);
harness_sign!(harness_mldsa65_sign, MlDsa65);
harness_sign!(harness_mldsa87_sign, MlDsa87);

#[cfg(test)]
mod tests {
    use super::*;

    /// Vérifie que le harness fonctionne : on signe, puis on vérifie la signature
    /// avec la clé publique correspondante.
    #[test]
    fn signe_puis_verifie() {
        use ml_dsa::{EncodedSignature, MlDsa65, Seed, Signature, SigningKey};

        let seed = [42u8; 32];
        let msg = [7u8; 64];
        let mut out = [0u8; 8192];

        let len = harness_mldsa65_sign(&seed, &msg, &mut out);
        assert_eq!(len, 3309, "taille d'une signature ML-DSA-65");

        // On relit la signature et on la vérifie avec la clé publique.
        let enc = EncodedSignature::<MlDsa65>::try_from(&out[..len]).unwrap();
        let sig = Signature::<MlDsa65>::decode(&enc).expect("signature décodable");
        let vk = SigningKey::<MlDsa65>::from_seed(&Seed::from(seed)).verifying_key();
        assert!(vk.verify_with_context(&msg, &[], &sig));

        // Empreinte simple de la signature : doit être IDENTIQUE entre vuln et fixed,
        // car le correctif ne change pas le résultat, seulement la façon de le calculer.
        let empreinte = out[..len]
            .iter()
            .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(b as u64));
        println!("empreinte de la signature : {empreinte:016x}");
    }
}

//! Générateur pseudo-aléatoire SplitMix64 (Sebastiano Vigna, domaine public).
//!
//! **Pas cryptographique** : il sert à tirer les pertes et la gigue du canal simulé, et les
//! graines des chaînes SIMULÉES. Un vrai drone tirerait sa graine d'un générateur cryptographique.
//! On l'écrit à la main (quelques lignes) plutôt que d'ajouter une dépendance, et parce qu'il est
//! reproductible : même graine, même simulation, même rapport.

/// L'état du générateur : un simple compteur de 64 bits.
pub struct Alea {
    etat: u64,
}

impl Alea {
    /// Un générateur initialisé avec `graine`.
    pub fn nouveau(graine: u64) -> Self {
        Self { etat: graine }
    }

    /// 64 bits pseudo-aléatoires. On avance le compteur d'une constante (le « nombre d'or »
    /// en 64 bits), puis on mélange ses bits par deux multiplications et trois décalages.
    pub fn suivant(&mut self) -> u64 {
        self.etat = self.etat.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.etat;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Un nombre à virgule dans [0, 1) : les 53 bits de poids fort, divisés par 2^53.
    pub fn flottant(&mut self) -> f64 {
        (self.suivant() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// Vrai avec la probabilité `p`.
    pub fn avec_probabilite(&mut self, p: f64) -> bool {
        self.flottant() < p
    }

    /// Un entier entre `min` et `max`, bornes incluses. (Le léger biais du modulo est sans
    /// importance pour simuler une gigue de quelques millisecondes.)
    pub fn entre(&mut self, min: u64, max: u64) -> u64 {
        min + self.suivant() % (max - min + 1)
    }

    /// Remplit un tableau d'octets.
    pub fn octets<const N: usize>(&mut self) -> [u8; N] {
        let mut sortie = [0u8; N];
        for morceau in sortie.chunks_mut(8) {
            let valeur = self.suivant().to_le_bytes();
            morceau.copy_from_slice(&valeur[..morceau.len()]);
        }
        sortie
    }
}

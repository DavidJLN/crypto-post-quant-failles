//! Tests du générateur pseudo-aléatoire du simulateur (SplitMix64).
//!
//! Il n'a rien de cryptographique : il sert à tirer les pertes et la gigue du canal simulé.
//! Ce qui compte ici, c'est qu'il soit REPRODUCTIBLE : même graine, même simulation.

use simulateur::alea::Alea;

#[test]
fn valeurs_de_reference_splitmix64() {
    // Premières sorties de SplitMix64 pour la graine 0 : valeurs publiées avec l'algorithme
    // (implémentation de référence de Sebastiano Vigna, splitmix64.c).
    let mut a = Alea::nouveau(0);
    assert_eq!(a.suivant(), 0xe220a8397b1dcdaf);
    assert_eq!(a.suivant(), 0x6e789e6aa1b965f4);
    assert_eq!(a.suivant(), 0x06c45d188009454f);
}

#[test]
fn meme_graine_meme_suite() {
    let mut a = Alea::nouveau(42);
    let mut b = Alea::nouveau(42);
    for _ in 0..100 {
        assert_eq!(a.suivant(), b.suivant());
    }
}

#[test]
fn flottant_dans_zero_un() {
    let mut a = Alea::nouveau(7);
    for _ in 0..10_000 {
        let x = a.flottant();
        assert!((0.0..1.0).contains(&x), "{x}");
    }
}

#[test]
fn entier_entre_bornes_incluses() {
    let mut a = Alea::nouveau(7);
    let mut vus = [false; 4];
    for _ in 0..1000 {
        let x = a.entre(10, 13);
        assert!((10..=13).contains(&x), "{x}");
        vus[(x - 10) as usize] = true;
    }
    assert_eq!(vus, [true; 4], "toutes les valeurs doivent sortir");
    assert_eq!(a.entre(5, 5), 5);
}

#[test]
fn frequence_d_un_evenement() {
    // Sur 100 000 tirages, « vrai avec la probabilité 0,3 » doit sortir environ 30 000 fois.
    let mut a = Alea::nouveau(1);
    let n = (0..100_000).filter(|_| a.avec_probabilite(0.3)).count();
    assert!((29_000..31_000).contains(&n), "{n}");
}

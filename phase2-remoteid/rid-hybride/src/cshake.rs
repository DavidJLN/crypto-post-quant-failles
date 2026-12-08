//! cSHAKE128 (NIST SP 800-185, §3), sur la permutation Keccak-f[1600] du crate `keccak`.
//!
//! ```text
//! cSHAKE128(X, L, N, S) = SHAKE128(X, L)                                      si N = S = ""
//!                       = KECCAK[256](bytepad(encode_string(N) ‖ encode_string(S), 168) ‖ X ‖ 00, L)
//! ```

/// Débit de Keccak[256] : 168 octets.
const DEBIT: usize = 168;

/// Une éponge Keccak[256] (capacité 256 bits), absorbée octet par octet.
struct Eponge {
    etat: [u64; 25],
    position: usize,
}

impl Eponge {
    fn nouvelle() -> Self {
        Self {
            etat: [0; 25],
            position: 0,
        }
    }

    fn permuter(&mut self) {
        keccak::Keccak::new().with_f1600(|f| f(&mut self.etat));
        self.position = 0;
    }

    fn xor_octet(&mut self, position: usize, octet: u8) {
        self.etat[position / 8] ^= u64::from(octet) << (8 * (position % 8));
    }

    fn absorber(&mut self, octets: &[u8]) {
        for &o in octets {
            self.xor_octet(self.position, o);
            self.position += 1;
            if self.position == DEBIT {
                self.permuter();
            }
        }
    }

    /// Complète jusqu'à un multiple du débit avec des zéros (la fin de `bytepad`).
    fn completer(&mut self) {
        if self.position != 0 {
            self.permuter();
        }
    }

    /// Termine l'absorption : `suffixe` porte les bits de domaine suivis du premier 1 du
    /// remplissage pad10*1 (0x1F pour SHAKE, 0x04 pour cSHAKE), puis le dernier 1.
    fn finir(&mut self, suffixe: u8) {
        self.xor_octet(self.position, suffixe);
        self.xor_octet(DEBIT - 1, 0x80);
        self.permuter();
    }

    fn extraire(&mut self, sortie: &mut [u8]) {
        for o in sortie {
            if self.position == DEBIT {
                self.permuter();
            }
            *o = (self.etat[self.position / 8] >> (8 * (self.position % 8))) as u8;
            self.position += 1;
        }
    }
}

/// `left_encode(x)` (SP 800-185, §2.3.1) : le nombre d'octets de x, puis x en gros-boutiste.
fn left_encode(x: u64, sortie: &mut [u8; 9]) -> &[u8] {
    let octets = x.to_be_bytes();
    let debut = octets.iter().position(|&o| o != 0).unwrap_or(7);
    let n = 8 - debut;
    sortie[0] = n as u8;
    sortie[1..=n].copy_from_slice(&octets[debut..]);
    &sortie[..=n]
}

/// `encode_string(s)` absorbé : la longueur de s en bits, puis s.
fn absorber_chaine(e: &mut Eponge, s: &[u8]) {
    let mut tampon = [0u8; 9];
    e.absorber(left_encode(8 * s.len() as u64, &mut tampon));
    e.absorber(s);
}

/// cSHAKE128 de `donnees`, avec le nom de fonction `n` et la personnalisation `s` ; remplit
/// `sortie` (L = 8 × sa longueur, en bits).
pub fn cshake128(donnees: &[u8], n: &[u8], s: &[u8], sortie: &mut [u8]) {
    let mut e = Eponge::nouvelle();
    let suffixe = if n.is_empty() && s.is_empty() {
        0x1F // SHAKE128
    } else {
        let mut tampon = [0u8; 9];
        e.absorber(left_encode(DEBIT as u64, &mut tampon));
        absorber_chaine(&mut e, n);
        absorber_chaine(&mut e, s);
        e.completer();
        0x04
    };
    e.absorber(donnees);
    e.finir(suffixe);
    e.extraire(sortie);
}

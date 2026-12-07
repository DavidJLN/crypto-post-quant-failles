//! Émettre et capturer des trames 802.11 brutes sur une interface en mode moniteur.
//!
//! Socket Linux `AF_PACKET` / `SOCK_RAW`, lié à une interface. En mode moniteur, le noyau
//! ajoute devant chaque trame capturée un en-tête radiotap, et en attend un devant chaque trame
//! émise (voir `rid_trames::beacon`). Il faut la capacité `CAP_NET_RAW` (voir `preparer.sh`).
//!
//! C'est le seul code `unsafe` du banc : appels directs au système (libc), chacun justifié.

use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

use rid_trames::beacon::{RADIOTAP_MINIMAL, sans_radiotap};

/// Tous les protocoles (ETH_P_ALL), en ordre réseau comme l'exige `AF_PACKET`.
fn tous_protocoles() -> u16 {
    (libc::ETH_P_ALL as u16).to_be()
}

/// L'adresse MAC de l'interface `nom`, lue dans `/sys/class/net/<nom>/address`.
pub fn adresse_mac(nom: &str) -> io::Result<[u8; 6]> {
    let texte = std::fs::read_to_string(format!("/sys/class/net/{nom}/address"))?;
    let mut mac = [0u8; 6];
    let mut parties = texte.trim().split(':');
    for octet in &mut mac {
        let partie = parties
            .next()
            .ok_or_else(|| io::Error::other("adresse MAC trop courte"))?;
        *octet = u8::from_str_radix(partie, 16).map_err(io::Error::other)?;
    }
    Ok(mac)
}

/// Une radio : un socket brut lié à une interface.
pub struct Radio {
    socket: OwnedFd,
    tampon: Vec<u8>,
}

impl Radio {
    /// Ouvre l'interface `nom` (par exemple `wlan0`, déjà en mode moniteur). Les lectures
    /// attendent au plus `attente` avant de rendre `None`.
    pub fn ouvrir(nom: &str, attente: Duration) -> io::Result<Self> {
        let nom_c = CString::new(nom).map_err(|_| io::Error::other("nom d'interface invalide"))?;
        // SAFETY : `nom_c` est une chaîne C valide, terminée par un zéro.
        let index = unsafe { libc::if_nametoindex(nom_c.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY : appel système sans pointeur ; le descripteur rendu est vérifié aussitôt.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                i32::from(tous_protocoles()),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY : `fd` est un descripteur valide qui vient d'être créé et que rien d'autre ne
        // possède : `OwnedFd` le fermera.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };

        // SAFETY : `sockaddr_ll` est une structure C dont l'état « tout à zéro » est valide.
        let mut adresse: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        adresse.sll_family = libc::AF_PACKET as u16;
        adresse.sll_protocol = tous_protocoles();
        adresse.sll_ifindex = index as i32;
        // SAFETY : pointeur et taille désignent `adresse`, vivante pendant l'appel.
        let r = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const adresse).cast(),
                std::mem::size_of::<libc::sockaddr_ll>() as u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }

        let delai = libc::timeval {
            tv_sec: attente.as_secs() as libc::time_t,
            tv_usec: attente.subsec_micros() as libc::suseconds_t,
        };
        // SAFETY : pointeur et taille désignent `delai`, vivante pendant l'appel.
        let r = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const delai).cast(),
                std::mem::size_of::<libc::timeval>() as u32,
            )
        };
        if r < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            socket,
            tampon: vec![0; 4096],
        })
    }

    /// Émet une trame 802.11 (sans radiotap : on ajoute l'en-tête minimal).
    pub fn emettre(&self, trame: &[u8]) -> io::Result<()> {
        let mut paquet = Vec::with_capacity(RADIOTAP_MINIMAL.len() + trame.len());
        paquet.extend_from_slice(&RADIOTAP_MINIMAL);
        paquet.extend_from_slice(trame);
        // SAFETY : pointeur et taille désignent `paquet`, vivant pendant l'appel.
        let n = unsafe {
            libc::send(
                self.socket.as_raw_fd(),
                paquet.as_ptr().cast(),
                paquet.len(),
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// Attend une trame (au plus le délai donné à l'ouverture). Rend la trame 802.11 sans son
    /// en-tête radiotap, ou `None` si rien n'est arrivé (ou si l'en-tête est invalide).
    pub fn recevoir(&mut self) -> io::Result<Option<&[u8]>> {
        // SAFETY : pointeur et taille désignent `self.tampon`, vivant pendant l'appel ;
        // le noyau écrit au plus `len` octets.
        let n = unsafe {
            libc::recv(
                self.socket.as_raw_fd(),
                self.tampon.as_mut_ptr().cast(),
                self.tampon.len(),
                0,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            return match e.kind() {
                io::ErrorKind::WouldBlock
                | io::ErrorKind::TimedOut
                | io::ErrorKind::Interrupted => Ok(None),
                _ => Err(e),
            };
        }
        Ok(sans_radiotap(&self.tampon[..n as usize]))
    }
}

//! Le vol simulé : un cercle de 100 m de rayon, à 150 m d'altitude et 10 m/s.
//!
//! Les grandeurs physiques sont converties en champs F3411 avec les mêmes formules (et le même
//! arrondi au plus proche) que la référence opendroneid-core-c.

use core::f64::consts::PI;

use rid_trames::message::Position;

/// Rayon moyen de la Terre (m), pour convertir des mètres en degrés.
const RAYON_TERRE_M: f64 = 6_371_000.0;

/// Un cercle parcouru à vitesse constante.
#[derive(Clone, Copy, Debug)]
pub struct Trajectoire {
    centre_lat: f64,
    centre_lon: f64,
    rayon_m: f64,
    vitesse_m_s: f64,
    altitude_m: f64,
}

impl Trajectoire {
    /// Le vol de démonstration, au-dessus de Paris (aucune émission réelle : banc virtuel).
    pub fn paris() -> Self {
        Self {
            centre_lat: 48.8566,
            centre_lon: 2.3522,
            rayon_m: 100.0,
            vitesse_m_s: 10.0,
            altitude_m: 150.0,
        }
    }

    /// La position `s` secondes après le décollage.
    pub fn position(&self, s: f64) -> Position {
        // Angle parcouru sur le cercle (sens trigonométrique, départ à l'est du centre).
        let angle = self.vitesse_m_s * s / self.rayon_m;
        let nord_m = self.rayon_m * angle.sin();
        let est_m = self.rayon_m * angle.cos();
        let lat = self.centre_lat + (nord_m / RAYON_TERRE_M).to_degrees();
        let lon = self.centre_lon
            + (est_m / (RAYON_TERRE_M * self.centre_lat.to_radians().cos())).to_degrees();
        // Cap (degrés depuis le nord, sens horaire) : tangente au cercle.
        let cap = (90.0 - (angle + PI / 2.0).to_degrees()).rem_euclid(360.0);

        let direction = (cap.round() as u32) % 360;
        let altitude = ((self.altitude_m + 1000.0) / 0.5).round() as u16;
        Position {
            statut: 2, // en vol
            ouest: direction >= 180,
            direction: (direction % 180) as u8,
            // Vitesse ≤ 63,75 m/s : pas de 0,25 m/s, sans multiplicateur.
            vitesse_h: (self.vitesse_m_s / 0.25).round() as u8,
            vitesse_v: 0,
            latitude: (lat * 1e7).round() as i32,
            longitude: (lon * 1e7).round() as i32,
            altitude_baro: altitude,
            altitude_geo: altitude,
            type_hauteur: 0,
            // Décollage au niveau du centre : hauteur = altitude de vol.
            hauteur: altitude,
            precision_h: 11, // < 3 m
            precision_v: 4,  // < 10 m
            precision_baro: 4,
            precision_vitesse: 3, // < 1 m/s
            horodatage: ((s % 3600.0) * 10.0).round() as u16,
            precision_temps: 1, // 0,1 s
            ..Position::default()
        }
    }
}

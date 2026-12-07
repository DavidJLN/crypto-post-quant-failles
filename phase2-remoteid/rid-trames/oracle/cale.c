/*
 * Cale entre Rust et opendroneid-core-c : des fonctions à arguments simples (octets, nombres),
 * pour ne pas reproduire en Rust les structures C de la bibliothèque (énumérations, champs de bits).
 *
 * Toutes renvoient 0 (ODID_SUCCESS) ou une valeur positive en cas de succès, sinon un code d'erreur.
 */

#include <string.h>
#include "opendroneid.h"

/* --- Basic ID --- */

int cale_basic_id_encoder(uint8_t sortie[25], int type_aeronef, int type_id, const uint8_t id[20])
{
    ODID_BasicID_data d;
    odid_initBasicIDData(&d);
    d.UAType = (ODID_uatype_t) type_aeronef;
    d.IDType = (ODID_idtype_t) type_id;
    memcpy(d.UASID, id, 20);
    d.UASID[20] = 0;
    return encodeBasicIDMessage((ODID_BasicID_encoded *) sortie, &d);
}

/* --- Location : grandeurs physiques, dans l'ordre de la structure Rust `Physique` --- */

typedef struct {
    double statut, direction, vitesse_h, vitesse_v, latitude, longitude;
    double altitude_baro, altitude_geo, type_hauteur, hauteur;
    double precision_h, precision_v, precision_baro, precision_vitesse, precision_temps, horodatage;
} cale_position;

int cale_position_encoder(uint8_t sortie[25], const cale_position *p)
{
    ODID_Location_data d;
    odid_initLocationData(&d);
    d.Status = (ODID_status_t) p->statut;
    d.Direction = (float) p->direction;
    d.SpeedHorizontal = (float) p->vitesse_h;
    d.SpeedVertical = (float) p->vitesse_v;
    d.Latitude = p->latitude;
    d.Longitude = p->longitude;
    d.AltitudeBaro = (float) p->altitude_baro;
    d.AltitudeGeo = (float) p->altitude_geo;
    d.HeightType = (ODID_Height_reference_t) p->type_hauteur;
    d.Height = (float) p->hauteur;
    d.HorizAccuracy = (ODID_Horizontal_accuracy_t) p->precision_h;
    d.VertAccuracy = (ODID_Vertical_accuracy_t) p->precision_v;
    d.BaroAccuracy = (ODID_Vertical_accuracy_t) p->precision_baro;
    d.SpeedAccuracy = (ODID_Speed_accuracy_t) p->precision_vitesse;
    d.TSAccuracy = (ODID_Timestamp_accuracy_t) p->precision_temps;
    d.TimeStamp = (float) p->horodatage;
    return encodeLocationMessage((ODID_Location_encoded *) sortie, &d);
}

int cale_position_decoder(const uint8_t entree[25], cale_position *p)
{
    ODID_Location_data d;
    int r = decodeLocationMessage(&d, (const ODID_Location_encoded *) entree);
    if (r != ODID_SUCCESS)
        return -1;
    p->statut = d.Status;
    p->direction = d.Direction;
    p->vitesse_h = d.SpeedHorizontal;
    p->vitesse_v = d.SpeedVertical;
    p->latitude = d.Latitude;
    p->longitude = d.Longitude;
    p->altitude_baro = d.AltitudeBaro;
    p->altitude_geo = d.AltitudeGeo;
    p->type_hauteur = d.HeightType;
    p->hauteur = d.Height;
    p->precision_h = d.HorizAccuracy;
    p->precision_v = d.VertAccuracy;
    p->precision_baro = d.BaroAccuracy;
    p->precision_vitesse = d.SpeedAccuracy;
    p->precision_temps = d.TSAccuracy;
    p->horodatage = d.TimeStamp;
    return 0;
}

/* --- Authentication : une page --- */

int cale_auth_encoder(uint8_t sortie[25], int type_auth, int page, int derniere_page, int longueur,
                      uint32_t horodatage, const uint8_t donnees[23])
{
    ODID_Auth_data d;
    odid_initAuthData(&d);
    d.AuthType = (ODID_authtype_t) type_auth;
    d.DataPage = (uint8_t) page;
    d.LastPageIndex = (uint8_t) derniere_page;
    d.Length = (uint8_t) longueur;
    d.Timestamp = horodatage;
    memcpy(d.AuthData, donnees, 23);
    return encodeAuthMessage((ODID_Auth_encoded *) sortie, &d);
}

/*
 * Décode un paquet de messages avec la référence, puis le ré-encode avec elle. Si la sortie est
 * identique à l'entrée, la référence a compris chaque message comme nous.
 * Renvoie la longueur ré-encodée, ou < 0.
 */
int cale_pack_aller_retour(const uint8_t *pack, size_t longueur, uint8_t *sortie, size_t taille)
{
    ODID_UAS_Data uas;
    int r = odid_message_process_pack(&uas, pack, longueur);
    if (r < 0)
        return r;
    return odid_message_build_pack(&uas, sortie, taille);
}

/*
 * Construit une trame beacon complète avec la référence, à partir d'un paquet de messages (décodé
 * puis ré-encodé par la référence). L'horodatage du beacon vient de l'horloge : à recopier avant
 * de comparer (octets 24 à 31). Renvoie la longueur de la trame, ou < 0.
 */
int cale_beacon(const uint8_t *pack, size_t longueur, const uint8_t mac[6], const char *ssid,
                size_t longueur_ssid, uint16_t intervalle_tu, uint8_t compteur,
                uint8_t *sortie, size_t taille)
{
    ODID_UAS_Data uas;
    int r = odid_message_process_pack(&uas, pack, longueur);
    if (r < 0)
        return r;
    return odid_wifi_build_message_pack_beacon_frame(&uas, (const char *) mac, ssid, longueur_ssid,
                                                     intervalle_tu, compteur, sortie, taille);
}

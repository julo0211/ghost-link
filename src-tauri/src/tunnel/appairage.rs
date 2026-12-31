//! Appairage en personne (couche 8).
//!
//! Code affiché par l'un, saisi par l'autre : 256 bits de secret + 20 bits de contrôle (contre les
//! fautes de frappe, pas une protection), soit 280 bits = 56 caractères Crockford base32, en 14
//! groupes de 4. Le secret sert de PSK à une poignée de main en mode appairage ; il n'existe qu'en
//! mémoire, pour UN pair désigné, 10 minutes au plus.
//!
//! Après chaque session appairée, le PSK avance : `S(e+1)` est dérivé de `S(e)` et de la clé de
//! session (voir `poignee::Cles::psk_suivant`). Chaque côté garde `S(e)` en plus de `S(e+1)` : la
//! session a pu se conclure d'un seul côté (M3 perdu).

#![forbid(unsafe_code)]

use super::poignee::{id_psk, Psk};
use crate::crypto::{kdf, Secret};
use std::collections::HashMap;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
pub(crate) const SYMBOLES: usize = 56;
const OCTETS: usize = 35; // 280 bits
/// Durée de vie d'un code affiché.
pub(crate) const VALIDITE: Duration = Duration::from_secs(600);

/// 20 bits de contrôle : empreinte publique du secret (détecte une faute de frappe).
fn controle(secret: &[u8; 32]) -> u32 {
    let e = kdf::empreinte(&[b"appairage/v1/controle", secret]);
    (u32::from(e[0]) << 12) | (u32::from(e[1]) << 4) | (u32::from(e[2]) >> 4)
}

/// Lit 5 bits à la position `pos` (bit de poids fort d'abord).
fn lire5(b: &[u8; OCTETS], pos: usize) -> u8 {
    let (o, d) = (pos / 8, pos % 8);
    let deux = (u16::from(b[o]) << 8) | u16::from(b.get(o + 1).copied().unwrap_or(0));
    ((deux >> (11 - d)) & 0x1f) as u8
}

fn ecrire5(b: &mut [u8; OCTETS], pos: usize, v: u8) {
    let (o, d) = (pos / 8, pos % 8);
    let deux = u16::from(v & 0x1f) << (11 - d);
    b[o] |= (deux >> 8) as u8;
    if o + 1 < OCTETS {
        b[o + 1] |= deux as u8;
    }
}

/// `XXXX-XXXX-…` (14 groupes de 4).
pub(crate) fn encoder(secret: &Secret<32>) -> String {
    let mut bits = Zeroizing::new([0u8; OCTETS]);
    bits[..32].copy_from_slice(secret.octets());
    let c = controle(secret.octets());
    bits[32] = (c >> 12) as u8;
    bits[33] = (c >> 4) as u8;
    bits[34] = ((c & 0xf) << 4) as u8;
    let mut s = String::with_capacity(SYMBOLES + SYMBOLES / 4 - 1);
    for i in 0..SYMBOLES {
        if i > 0 && i % 4 == 0 {
            s.push('-');
        }
        s.push(char::from(ALPHABET[usize::from(lire5(&bits, i * 5))]));
    }
    s
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ErreurCode {
    /// Pas exactement 56 caractères utiles.
    Longueur(usize),
    /// Caractère hors alphabet (après tolérance O→0, I/L→1).
    Caractere(char),
    /// Contrôle faux : faute de frappe.
    Controle,
}

impl std::fmt::Display for ErreurCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Longueur(n) => write!(f, "le code doit compter {SYMBOLES} caractères ({n} saisis)"),
            Self::Caractere(c) => write!(f, "caractère « {c} » impossible dans un code"),
            Self::Controle => write!(f, "code incorrect : vérifie chaque groupe de 4 caractères"),
        }
    }
}

/// Tolère minuscules, espaces, tirets et les confusions O/0 et I/L/1.
pub(crate) fn decoder(texte: &str) -> Result<Secret<32>, ErreurCode> {
    let mut v = Zeroizing::new(Vec::with_capacity(SYMBOLES));
    for c in texte.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        let c = match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let i = ALPHABET.iter().position(|&a| char::from(a) == c).ok_or(ErreurCode::Caractere(c))?;
        v.push(i as u8);
        if v.len() > SYMBOLES {
            return Err(ErreurCode::Longueur(texte.chars().filter(|c| *c != '-' && !c.is_whitespace()).count()));
        }
    }
    if v.len() != SYMBOLES {
        return Err(ErreurCode::Longueur(v.len()));
    }
    let mut bits = Zeroizing::new([0u8; OCTETS]);
    for (i, &x) in v.iter().enumerate() {
        ecrire5(&mut bits, i * 5, x);
    }
    let secret = Secret::<32>::depuis(&bits[..32]).expect("32 octets");
    let c = (u32::from(bits[32]) << 12) | (u32::from(bits[33]) << 4) | (u32::from(bits[34]) >> 4);
    if bits[34] & 0x0f != 0 || c != controle(secret.octets()) {
        return Err(ErreurCode::Controle);
    }
    Ok(secret)
}

struct EnAttente {
    secret: Secret<32>,
    depuis: Instant,
}

/// Codes affichés en attente de saisie, par identifiant iroh permanent du pair désigné.
#[derive(Default)]
pub(crate) struct Appairages(StdMutex<HashMap<[u8; 32], EnAttente>>);

impl Appairages {
    /// Nouveau secret pour ce pair (remplace un code précédent) ; rend le code à afficher.
    pub(crate) fn afficher(&self, pair: [u8; 32]) -> String {
        let secret = Secret::aleatoire();
        let code = encoder(&secret);
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, e| e.depuis.elapsed() < VALIDITE);
        m.insert(pair, EnAttente { secret, depuis: Instant::now() });
        code
    }

    /// Copie du secret en attente pour ce pair, s'il n'a pas expiré.
    pub(crate) fn secret_pour(&self, pair: &[u8; 32]) -> Option<Secret<32>> {
        self.secret_pour_a(pair, Instant::now())
    }

    fn secret_pour_a(&self, pair: &[u8; 32], maintenant: Instant) -> Option<Secret<32>> {
        let mut m = self.0.lock().unwrap_or_else(|e| e.into_inner());
        m.retain(|_, e| maintenant.saturating_duration_since(e.depuis) < VALIDITE);
        m.get(pair).and_then(|e| Secret::depuis(e.secret.octets()))
    }

    /// Appairage conclu ou annulé : le code ne sert qu'une fois.
    pub(crate) fn retirer(&self, pair: &[u8; 32]) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(pair);
    }
}

fn copie(s: &Secret<32>) -> Secret<32> {
    Secret::depuis(s.octets()).expect("32 octets")
}

/// Secrets gardés par pair. Assez pour survivre à des sessions concurrentes (fichier, groupe,
/// numérotation croisée) conclues d'un seul côté ; la poignée de main les propose tous.
pub(crate) const PSK_GARDES: usize = 4;

/// Après une session réussie qui a utilisé `utilise` et dérivé `suivant` :
/// `[suivant, utilise, autres par époque décroissante]`, sans ceux d'époque inférieure à celle de
/// `utilise`, au plus `PSK_GARDES`.
///
/// Pourquoi les deux côtés gardent un secret commun quelles que soient les pertes (M3 perdu,
/// coffre non réécrit) : le répondeur retient le secret commun de plus grande époque
/// (`poignee::choisir_psk`), donc les sessions démarrées sur le même état utilisent toutes le même
/// secret ; un côté qui conclut le garde en deuxième position (réinséré depuis la copie portée par
/// l'issue, même si une session concurrente l'avait évincé), un côté qui ne conclut pas n'a rien
/// changé. Vérifié par simulation, pas à pas et entrelacée (`p5_les_psk_restent_synchronises…`).
pub(crate) fn avancer(psk: &mut Vec<Psk>, utilise: &Psk, suivant: &Secret<32>) {
    let e = utilise.epoque;
    let nouveau = Psk { epoque: e.saturating_add(1), secret: copie(suivant) };
    // Session conclue en retard (son secret est plus ancien que l'ancre, le secret utilisé par une
    // session conclue depuis) : elle ne déplace ni la tête ni l'ancre, ses secrets ne sont gardés
    // que s'il reste de la place parmi les plus récents.
    if let Some(ancre) = psk.get(1).filter(|a| ordre_canonique(utilise) < ordre_canonique(a)) {
        let plancher = ancre.epoque;
        let queue = psk.split_off(2);
        let mut reste: Vec<Psk> = queue.into_iter().chain([utilise.clone(), nouveau]).filter(|p| p.epoque >= plancher && !psk.iter().any(|t| t.secret.egal(&p.secret))).collect();
        reste.sort_by(|a, b| ordre_canonique(b).cmp(&ordre_canonique(a)));
        reste.dedup_by(|a, b| a.secret.egal(&b.secret));
        psk.extend(reste);
        psk.truncate(PSK_GARDES);
        return;
    }
    psk.retain(|p| p.epoque >= e && !p.secret.egal(&utilise.secret) && !p.secret.egal(suivant));
    psk.sort_by(|a, b| b.epoque.cmp(&a.epoque));
    psk.insert(0, utilise.clone());
    psk.insert(0, nouveau);
    psk.truncate(PSK_GARDES);
}

/// Ordre du choix de `poignee::choisir_psk` : époque, puis le plus petit identifiant.
fn ordre_canonique(p: &Psk) -> (u64, std::cmp::Reverse<[u8; 16]>) {
    (p.epoque, std::cmp::Reverse(id_psk(&p.secret)))
}

/// Après un appairage en personne réussi : `[S(1)]` (le code ne resservira pas).
pub(crate) fn apres_appairage(suivant: &Secret<32>) -> Vec<Psk> {
    vec![Psk { epoque: 1, secret: copie(suivant) }]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixe() -> Secret<32> {
        Secret::depuis(&core::array::from_fn::<u8, 32, _>(|i| (i as u8).wrapping_mul(37).wrapping_add(11))).unwrap()
    }

    #[test]
    fn p5_code_d_appairage_aller_retour_et_format() {
        for s in [fixe(), Secret::aleatoire(), Secret::depuis(&[0; 32]).unwrap(), Secret::depuis(&[0xff; 32]).unwrap()] {
            let code = encoder(&s);
            assert_eq!(code.len(), SYMBOLES + 13);
            assert_eq!(code.split('-').count(), 14);
            assert!(code.split('-').all(|g| g.len() == 4));
            assert!(decoder(&code).unwrap().egal(&s));
        }
    }

    #[test]
    fn p5_code_d_appairage_tolere_la_saisie_humaine() {
        let s = fixe();
        let code = encoder(&s);
        let compact: String = code.chars().filter(|c| *c != '-').collect();
        let espace = compact.chars().enumerate().map(|(i, c)| if i % 4 == 3 { format!("{c} ") } else { c.to_string() }).collect::<String>();
        for variante in [compact.to_lowercase(), espace, compact.replace('0', "O").replace('1', "l")] {
            assert!(decoder(&variante).unwrap().egal(&s), "{variante}");
        }
    }

    #[test]
    fn p5_toute_faute_de_frappe_d_un_caractere_est_detectee() {
        let code: Vec<u8> = encoder(&fixe()).bytes().filter(|&b| b != b'-').collect();
        let mut essais = 0;
        for i in 0..SYMBOLES {
            for &autre in ALPHABET.iter() {
                if autre == code[i] {
                    continue;
                }
                let mut v = code.clone();
                v[i] = autre;
                let texte = String::from_utf8(v).unwrap();
                assert_eq!(decoder(&texte).err(), Some(ErreurCode::Controle), "position {i} → {}", char::from(autre));
                essais += 1;
            }
        }
        assert_eq!(essais, SYMBOLES * 31);
        // Inversion de deux caractères voisins.
        for i in 0..SYMBOLES - 1 {
            if code[i] != code[i + 1] {
                let mut v = code.clone();
                v.swap(i, i + 1);
                assert!(decoder(&String::from_utf8(v).unwrap()).is_err(), "inversion {i}");
            }
        }
    }

    #[test]
    fn p5_code_mal_forme_refuse() {
        let code = encoder(&fixe());
        assert_eq!(decoder(&code[..code.len() - 1]).err(), Some(ErreurCode::Longueur(55)));
        assert!(matches!(decoder(&format!("{code}A")), Err(ErreurCode::Longueur(57))));
        assert_eq!(decoder(&code.replacen(&code[..1], "U", 1)).err(), Some(ErreurCode::Caractere('U')));
        assert_eq!(decoder("").err(), Some(ErreurCode::Longueur(0)));
        // Bits de bourrage non nuls : le dernier symbole porte 1 bit de contrôle + 4 bits nuls.
        let mut v: Vec<u8> = code.bytes().filter(|&b| b != b'-').collect();
        let dernier = ALPHABET.iter().position(|&a| a == v[SYMBOLES - 1]).unwrap();
        v[SYMBOLES - 1] = ALPHABET[(dernier & 0x10) | 0x01];
        assert_eq!(decoder(&String::from_utf8(v).unwrap()).err(), Some(ErreurCode::Controle));
    }

    #[test]
    fn p5_code_en_attente_par_pair_et_expire() {
        let a = Appairages::default();
        let code = a.afficher([1; 32]);
        assert!(a.secret_pour(&[1; 32]).unwrap().egal(&decoder(&code).unwrap()));
        assert!(a.secret_pour(&[2; 32]).is_none(), "un code n'est valable que pour le pair désigné");
        assert!(a.secret_pour_a(&[1; 32], Instant::now() + VALIDITE + Duration::from_secs(1)).is_none(), "expiré");
        assert!(a.secret_pour(&[1; 32]).is_none(), "l'entrée expirée a été purgée");
        let c1 = a.afficher([3; 32]);
        let c2 = a.afficher([3; 32]);
        assert_ne!(c1, c2);
        assert!(a.secret_pour(&[3; 32]).unwrap().egal(&decoder(&c2).unwrap()), "le dernier code remplace le précédent");
        a.retirer(&[3; 32]);
        assert!(a.secret_pour(&[3; 32]).is_none());
    }

    fn s(o: u8) -> Secret<32> {
        Secret::<32>::depuis(&[o; 32]).unwrap()
    }

    fn epoques(psk: &[Psk]) -> Vec<u64> {
        psk.iter().map(|p| p.epoque).collect()
    }

    #[test]
    fn p5_le_psk_avance_et_garde_le_secret_utilise() {
        let de = |epoque: u64, o: u8| Psk { epoque, secret: s(o) };
        let mut psk = apres_appairage(&s(1));
        assert_eq!(epoques(&psk), vec![1]);
        avancer(&mut psk, &de(1, 1), &s(2));
        assert_eq!(epoques(&psk), vec![2, 1]);
        assert!(psk[0].secret.egal(&s(2)) && psk[1].secret.egal(&s(1)));
        // Session à l'époque 1 (le pair n'avait pas conclu la précédente) : nouvelle branche S(2).
        avancer(&mut psk, &de(1, 1), &s(3));
        assert_eq!(epoques(&psk), vec![2, 1, 2]);
        assert!(psk[0].secret.egal(&s(3)) && psk[1].secret.egal(&s(1)) && psk[2].secret.egal(&s(2)));
        // Session à l'époque 2 sur la branche s(3) : l'époque 1 est oubliée, l'autre branche reste.
        avancer(&mut psk, &de(2, 3), &s(4));
        assert_eq!(epoques(&psk), vec![3, 2, 2]);
        assert!(psk[0].secret.egal(&s(4)) && psk[1].secret.egal(&s(3)) && psk[2].secret.egal(&s(2)));
        // Jamais plus de PSK_GARDES, et le secret utilisé reste en deuxième position.
        for o in 10..20 {
            avancer(&mut psk, &de(2, 3), &s(o));
            assert!(psk.len() <= PSK_GARDES);
            assert!(psk[1].secret.egal(&s(3)));
        }
        // Le secret utilisé revient même s'il avait été évincé (session concurrente plus lente) :
        // époque 3, plus récent que l'ancre (époque 2), il devient l'ancre.
        assert!(!psk.iter().any(|p| p.secret.egal(&s(99))));
        avancer(&mut psk, &de(3, 99), &s(50));
        assert_eq!(epoques(&psk)[..2], [4, 3]);
        assert!(psk[0].secret.egal(&s(50)) && psk[1].secret.egal(&s(99)));
        // Session conclue en retard (époque 2, plus ancienne que l'ancre) : ni la tête ni l'ancre
        // ne bougent, et son secret, sous le plancher de l'ancre, n'est pas gardé.
        avancer(&mut psk, &de(2, 77), &s(78));
        assert!(psk[0].secret.egal(&s(50)) && psk[1].secret.egal(&s(99)));
        assert!(!psk.iter().any(|p| p.secret.egal(&s(77))));
        assert!(psk.len() <= PSK_GARDES);
    }

    /// Générateur déterministe (xorshift64*) : la simulation doit être reproductible.
    struct Alea(u64);

    impl Alea {
        fn suivant(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn sous(&mut self, n: u64) -> u64 {
            self.suivant() % n
        }
    }

    /// Choix du répondeur quand l'initiateur propose tout ce qu'il garde (comme la poignée de main).
    fn choisir(initiateur: &[Psk], repondeur: &[Psk]) -> Option<Psk> {
        let proposes: Vec<[u8; 16]> = initiateur.iter().take(PSK_GARDES).map(|p| id_psk(&p.secret)).collect();
        crate::tunnel::poignee::choisir_psk(&proposes, repondeur).cloned()
    }

    fn synchronises(cotes: &[Vec<Psk>; 2]) -> bool {
        choisir(&cotes[0], &cotes[1]).is_some() && choisir(&cotes[1], &cotes[0]).is_some()
    }

    /// Pour l'historique d'un échec : époque et premier octet du secret (pas de MAC, la simulation
    /// en affiche des millions).
    fn etat(c: &[Psk]) -> String {
        c.iter().map(|p| format!("{}:{:02x}", p.epoque, p.secret.octets()[0])).collect::<Vec<_>>().join(",")
    }

    /// Pas à pas : toutes les sessions d'un pas démarrent avant qu'aucune ne conclue, chaque côté
    /// conclut un sous-ensemble quelconque, dans un ordre quelconque.
    #[test]
    fn p5_les_psk_restent_synchronises_malgre_sessions_concurrentes_et_pertes() {
        for graine in 1..=200u64 {
            let mut a = Alea(graine.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
            let commun = Secret::aleatoire();
            let mut cotes = [apres_appairage(&commun), apres_appairage(&commun)];
            let mut serie_perdue = 0u32;
            let mut historique: Vec<String> = Vec::new();
            for pas in 0..400 {
                // Des séries où un côté ne conclut jamais (M3 perdu, coffre non réécrit).
                if serie_perdue == 0 && a.sous(20) == 0 {
                    serie_perdue = 1 + a.sous(12) as u32;
                }
                let sourd = (graine + pas) as usize % 2;
                let mut sessions = Vec::new();
                for _ in 0..1 + a.sous(3) {
                    let ini = a.sous(2) as usize;
                    let Some(utilise) = choisir(&cotes[ini], &cotes[1 - ini]) else {
                        panic!("graine {graine}, pas {pas} : plus aucun secret commun\n{}", historique.join("\n"));
                    };
                    historique.push(format!("  pas {pas} session {} : I={ini} sur {}", sessions.len(), etat(std::slice::from_ref(&utilise))));
                    sessions.push((utilise, Secret::aleatoire()));
                }
                let mut conclusions = Vec::new();
                for k in 0..sessions.len() {
                    for cote in 0..2 {
                        if !((serie_perdue > 0 && cote == sourd) || a.sous(8) == 0) {
                            conclusions.push((k, cote));
                        }
                    }
                }
                for i in (1..conclusions.len()).rev() {
                    conclusions.swap(i, a.sous(i as u64 + 1) as usize);
                }
                for (k, cote) in conclusions {
                    let (utilise, suivant) = &sessions[k];
                    avancer(&mut cotes[cote], utilise, suivant);
                    assert!(cotes[cote].len() <= PSK_GARDES);
                    historique.push(format!("  pas {pas} : côté {cote} conclut la session {k} → {}", etat(&cotes[cote])));
                }
                serie_perdue = serie_perdue.saturating_sub(1);
                historique.push(format!("pas {pas} fini : A=[{}] B=[{}]", etat(&cotes[0]), etat(&cotes[1])));
                if historique.len() > 40 {
                    historique.drain(..historique.len() - 40);
                }
                assert!(synchronises(&cotes), "graine {graine}, pas {pas}\n{}", historique.join("\n"));
            }
        }
    }

    /// Entrelacé : une session peut démarrer pendant qu'une autre n'est conclue que d'un côté,
    /// jusqu'à `en_vol_max` sessions en vol, pertes aléatoires et longues séries de pertes d'un
    /// côté. `Securite::tour` sérialise les poignées de main d'un pair des deux côtés : le régime
    /// réel est UNE session en vol. Deux sont vérifiées par marge.
    ///
    /// Mesuré le 2026-12-13 (120 graines × 3000 événements) : 0 désynchronisation à 1 et 2 en
    /// vol, 6 graines sur 120 à 3, 80 à 4, 120 à 6. La règle ne tient donc PAS sans la
    /// sérialisation : ne pas la retirer.
    fn simuler_sessions_entrelacees(niveaux: &[usize], graines: u64, evenements: u32) {
        for &en_vol_max in niveaux {
            for graine in 1..=graines {
                let mut a = Alea(graine.wrapping_mul(0xd1b5_4a32_d192_ed03) ^ en_vol_max as u64 | 1);
                let commun = Secret::aleatoire();
                let mut cotes = [apres_appairage(&commun), apres_appairage(&commun)];
                // (secret utilisé, suivant, pour chaque côté : Some(conclura ?) tant qu'il n'a pas fini)
                let mut en_vol: Vec<(Psk, Secret<32>, [Option<bool>; 2])> = Vec::new();
                let mut sourd: Option<(usize, u32)> = None;
                let mut historique: Vec<String> = Vec::new();
                for evt in 0..evenements {
                    if sourd.is_none() && a.sous(200) == 0 {
                        sourd = Some((a.sous(2) as usize, 1 + a.sous(60) as u32));
                    }
                    if en_vol.is_empty() || (en_vol.len() < en_vol_max && a.sous(3) == 0) {
                        let ini = a.sous(2) as usize;
                        let Some(utilise) = choisir(&cotes[ini], &cotes[1 - ini]) else {
                            panic!("{en_vol_max} en vol, graine {graine}, événement {evt} : plus aucun secret commun\n{}", historique.join("\n"));
                        };
                        let conclut = [0usize, 1].map(|c| Some(!(sourd.is_some_and(|(s, _)| s == c) || a.sous(8) == 0)));
                        historique.push(format!("{evt} : démarre I={ini} sur {} {conclut:?}", etat(std::slice::from_ref(&utilise))));
                        en_vol.push((utilise, Secret::aleatoire(), conclut));
                    } else {
                        let i = a.sous(en_vol.len() as u64) as usize;
                        let restants: Vec<usize> = (0..2).filter(|&c| en_vol[i].2[c].is_some()).collect();
                        let cote = restants[a.sous(restants.len() as u64) as usize];
                        let (utilise, suivant, fin) = &mut en_vol[i];
                        if fin[cote].take() == Some(true) {
                            avancer(&mut cotes[cote], utilise, suivant);
                            assert!(cotes[cote].len() <= PSK_GARDES);
                        }
                        historique.push(format!("{evt} : côté {cote} finit {i} → A=[{}] B=[{}]", etat(&cotes[0]), etat(&cotes[1])));
                        if fin.iter().all(Option::is_none) {
                            en_vol.remove(i);
                        }
                    }
                    if let Some((c, n)) = sourd {
                        sourd = (n > 1).then(|| (c, n - 1));
                    }
                    if historique.len() > 60 {
                        historique.drain(..historique.len() - 60);
                    }
                    assert!(synchronises(&cotes), "{en_vol_max} en vol, graine {graine}, événement {evt}\n{}", historique.join("\n"));
                }
            }
        }
    }

    #[test]
    fn p5_les_psk_restent_synchronises_avec_des_sessions_entrelacees() {
        simuler_sessions_entrelacees(&[1, 2], 30, 1500);
    }

    /// Même simulation, à la taille de la mesure du 2026-12-13 (≈ 5 min en debug).
    #[test]
    #[ignore]
    fn p5_les_psk_restent_synchronises_avec_des_sessions_entrelacees_campagne() {
        simuler_sessions_entrelacees(&[1, 2], 120, 3000);
    }
}

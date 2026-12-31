//! Harness de fuzzing DÉTERMINISTE (couche 9), sans outillage externe : ni nightly, ni
//! cargo-fuzz. Une campagne part de graines VALIDES (écrites par les vrais encodeurs), les mute
//! avec un xorshift à graine fixe (donc rejouable à l'identique) et vérifie sur chaque entrée :
//! - aucune panique ;
//! - aucune allocation unitaire au-delà du plafond du format (allocateur compteur ci-dessous) :
//!   un pair qui annonce une longueur ne doit jamais faire allouer plus que la borne prévue ;
//! - l'invariant propre à la cible, fourni par l'appelant.
//!
//! Un échec affiche la campagne, la graine, le numéro et l'entrée en hexadécimal.
//! Les cibles prennent `&[u8]` : une cible cargo-fuzz tient en une ligne. Trois existent,
//! `reencodage`, `nettoyage_images` et `reseau` (`src-tauri/fuzz`, mode d'emploi en tête de son
//! Cargo.toml).
//!
//! Ce module n'existe que dans le binaire de test (`#[cfg(test)]` dans main.rs) et dans la cible
//! `reseau`, qui l'inclut : l'allocateur compteur ne touche jamais l'application livrée.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

thread_local! {
    /// Plus grande allocation unitaire demandée par CE thread depuis la dernière remise à zéro.
    static PLUS_GRANDE: Cell<usize> = const { Cell::new(0) };
    /// Octets que CE thread a demandés et pas encore rendus, et leur plus haut niveau.
    static TENUS: Cell<isize> = const { Cell::new(0) };
    static PIC_TENU: Cell<isize> = const { Cell::new(0) };
    /// Octets que `blocs_rendus_avec` cherche dans les blocs rendus par CE thread, et combien de
    /// blocs les contenaient encore.
    static MARQUE: Cell<Option<[u8; 8]>> = const { Cell::new(None) };
    static MARQUES: Cell<usize> = const { Cell::new(0) };
}

struct Compteur;

// SAFETY : tout est délégué tel quel à `System`. La seule chose ajoutée est l'écriture d'un
// entier dans un `Cell` local au thread, initialisé en `const` : aucune allocation, aucune
// panique, et `try_with` tolère un thread en cours de destruction. `chercher_marque` lit en plus un
// bloc encore alloué, sur demande d'un test.
unsafe impl GlobalAlloc for Compteur {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        noter(l.size());
        tenir(l.size() as isize);
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        noter(l.size());
        tenir(l.size() as isize);
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        noter(n);
        tenir(n as isize); // l'ancien bloc et le nouveau existent ensemble, le temps de la copie
        tenir(-(l.size() as isize));
        unsafe { chercher_marque(p, l.size()) }; // `System` peut le déplacer, sans rien effacer
        unsafe { System.realloc(p, l, n) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        tenir(-(l.size() as isize));
        unsafe { chercher_marque(p, l.size()) };
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOCATEUR: Compteur = Compteur;

fn noter(n: usize) {
    let _ = PLUS_GRANDE.try_with(|c| {
        if n > c.get() {
            c.set(n)
        }
    });
}

fn tenir(delta: isize) {
    let _ = TENUS.try_with(|t| {
        t.set(t.get() + delta);
        let _ = PIC_TENU.try_with(|p| p.set(p.get().max(t.get())));
    });
}

/// SAFETY : `p` désigne `taille` octets encore alloués. Lecture volatile : une partie du bloc peut
/// n'avoir jamais été écrite.
unsafe fn chercher_marque(p: *const u8, taille: usize) {
    let Ok(Some(marque)) = MARQUE.try_with(Cell::get) else { return };
    let ici = |i: usize| marque.iter().enumerate().all(|(j, m)| unsafe { p.add(i + j).read_volatile() } == *m);
    if (0..(taille + 1).saturating_sub(marque.len())).any(ici) {
        let _ = MARQUES.try_with(|n| n.set(n.get() + 1));
    }
}

/// Exécute `f` et rend le nombre de blocs que CE thread a rendus à l'allocateur pendant `f` alors
/// qu'ils contenaient encore `marque` : un secret non effacé.
pub(crate) fn blocs_rendus_avec<R>(marque: [u8; 8], f: impl FnOnce() -> R) -> (R, usize) {
    MARQUES.with(|n| n.set(0));
    MARQUE.with(|m| m.set(Some(marque)));
    let r = f();
    MARQUE.with(|m| m.set(None));
    (r, MARQUES.with(Cell::get))
}

/// Exécute `f` et rend le plus d'octets que CE thread a tenus en même temps pendant `f`, au-delà de
/// ce qu'il tenait déjà.
pub(crate) fn pic_tenu<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let base = TENUS.with(Cell::get);
    let avant = PIC_TENU.with(|c| c.replace(base));
    let r = f();
    let pic = PIC_TENU.with(|c| {
        let pic = c.get();
        c.set(avant.max(pic));
        pic
    });
    (r, (pic - base) as usize)
}

/// Exécute `f` et rend la plus grande allocation unitaire faite par CE thread pendant `f`.
/// Les mesures s'emboîtent : le pic extérieur garde le maximum des deux.
pub(crate) fn plus_grande_allocation<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let avant = PLUS_GRANDE.with(|c| c.replace(0));
    let r = f();
    let pic = PLUS_GRANDE.with(|c| {
        let pic = c.get();
        c.set(avant.max(pic));
        pic
    });
    (r, pic)
}

/// Exécute jusqu'au bout un futur qui ne lit et n'écrit que de la mémoire (`&[u8]`, `Vec<u8>`) :
/// il ne doit jamais attendre. S'il attend, c'est un bug de la cible ou du harness.
pub(crate) fn executer<F: std::future::Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match f.as_mut().poll(&mut cx) {
        std::task::Poll::Ready(v) => v,
        std::task::Poll::Pending => panic!("futur en attente alors que l'entrée est en mémoire"),
    }
}

/// xorshift64 : déterministe, sans dépendance. Pas cryptographique, et il n'a pas à l'être.
pub(crate) struct Alea(u64);

impl Alea {
    pub(crate) fn new(graine: u64) -> Self {
        Alea(graine | 1)
    }
    pub(crate) fn suivant(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    /// Entier dans `0..n` (`n` = 0 traité comme 1).
    pub(crate) fn sous(&mut self, n: usize) -> usize {
        (self.suivant() % n.max(1) as u64) as usize
    }
}

/// Valeurs qui cassent les champs de longueur : zéro, signes, débordements, maxima.
const FRONTIERES: [u64; 17] = [
    0,
    1,
    0x7F,
    0x80,
    0xFF,
    0x100,
    0x7FFF,
    0x8000,
    0xFFFF,
    0x1_0000,
    0x7FFF_FFFF,
    0x8000_0000,
    0xFFFF_FFFF,
    0x1_0000_0000,
    0x8000_0000_0000_0000,
    u64::MAX - 1,
    u64::MAX,
];

/// Une à quatre mutations empilées sur une copie de `entree`. `bornes` : limites propres au
/// format (plafond, plafond + 1…), tentées en priorité sur les champs de longueur.
pub(crate) fn muter(a: &mut Alea, entree: &[u8], bornes: &[u64]) -> Vec<u8> {
    let mut v = entree.to_vec();
    for _ in 0..1 + a.sous(4) {
        match a.sous(10) {
            // bit inversé
            0 => {
                if !v.is_empty() {
                    let i = a.sous(v.len());
                    v[i] ^= 1 << a.sous(8);
                }
            }
            // octet remplacé par une valeur limite
            1 => {
                if !v.is_empty() {
                    let i = a.sous(v.len());
                    v[i] = [0, 1, 0x7F, 0x80, 0xFF][a.sous(5)];
                }
            }
            // champ de 2, 4 ou 8 octets écrasé par une frontière, gros- ou petit-boutiste
            2 | 3 => {
                let w = [2usize, 4, 8][a.sous(3)];
                if v.len() >= w {
                    let i = a.sous(v.len() - w + 1);
                    let f = if !bornes.is_empty() && a.sous(2) == 0 {
                        bornes[a.sous(bornes.len())]
                    } else {
                        FRONTIERES[a.sous(FRONTIERES.len())]
                    };
                    if a.sous(2) == 0 {
                        v[i..i + w].copy_from_slice(&f.to_be_bytes()[8 - w..]);
                    } else {
                        v[i..i + w].copy_from_slice(&f.to_le_bytes()[..w]);
                    }
                }
            }
            // troncature
            4 => {
                let i = a.sous(v.len() + 1);
                v.truncate(i);
            }
            // insertion d'octets aléatoires
            5 => {
                let i = a.sous(v.len() + 1);
                let k = 1 + a.sous(16);
                let ajout: Vec<u8> = (0..k).map(|_| a.suivant() as u8).collect();
                v.splice(i..i, ajout);
            }
            // suppression d'un morceau
            6 => {
                if !v.is_empty() {
                    let i = a.sous(v.len());
                    let k = (1 + a.sous(16)).min(v.len() - i);
                    v.drain(i..i + k);
                }
            }
            // duplication d'un morceau ailleurs
            7 => {
                if !v.is_empty() {
                    let i = a.sous(v.len());
                    let k = (1 + a.sous(32)).min(v.len() - i);
                    let morceau = v[i..i + k].to_vec();
                    let j = a.sous(v.len() + 1);
                    v.splice(j..j, morceau);
                }
            }
            // queue aléatoire
            8 => {
                for _ in 0..a.sous(64) {
                    v.push(a.suivant() as u8);
                }
            }
            // deux octets échangés
            _ => {
                if v.len() >= 2 {
                    let (i, j) = (a.sous(v.len()), a.sous(v.len()));
                    v.swap(i, j);
                }
            }
        }
    }
    v
}

fn hex(o: &[u8], max: usize) -> String {
    let mut s: String = o.iter().take(max).map(|b| format!("{b:02x}")).collect();
    if o.len() > max {
        s.push('…');
    }
    s
}

/// Ce qu'une campagne a exercé.
#[derive(Debug)]
pub(crate) struct Bilan {
    pub(crate) entrees: usize,
    pub(crate) pic: usize,
}

/// Passe les `graines`, puis `n` entrées mutées, dans `cible`. Panique avec de quoi rejouer
/// sur : panique de la cible, invariant violé (`Err`), allocation unitaire > `plafond`.
pub(crate) fn campagne(
    nom: &str,
    graine: u64,
    graines: &[Vec<u8>],
    n: usize,
    bornes: &[u64],
    plafond: usize,
    cible: impl Fn(&[u8]) -> Result<(), String>,
) -> Bilan {
    assert!(!graines.is_empty(), "campagne {nom} sans graine");
    let mut a = Alea::new(graine);
    let mut pic_max = 0;
    let total = graines.len() + n;
    for i in 0..total {
        let entree = if i < graines.len() {
            graines[i].clone()
        } else {
            let g = &graines[a.sous(graines.len())];
            muter(&mut a, g, bornes)
        };
        let (r, pic) = plus_grande_allocation(|| std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| cible(&entree))));
        let rejouer = || format!("campagne {nom}, graine {graine:#x}, entrée n°{i} ({} octets) : {}", entree.len(), hex(&entree, 256));
        match r {
            Err(_) => panic!("PANIQUE — {}", rejouer()),
            Ok(Err(e)) => panic!("INVARIANT VIOLÉ ({e}) — {}", rejouer()),
            Ok(Ok(())) => {}
        }
        assert!(pic <= plafond, "ALLOCATION DE {pic} OCTETS > plafond {plafond} — {}", rejouer());
        pic_max = pic_max.max(pic);
    }
    println!("fuzz {nom} : {total} entrées, 0 panique, plus grande allocation {pic_max} o (plafond {plafond})");
    Bilan { entrees: total, pic: pic_max }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ce qui est rendu avant ne compte plus ; un tableau qui grandit compte deux fois, le temps de la copie.
    #[test]
    fn c9_le_compteur_voit_ce_qui_est_tenu_en_meme_temps() {
        let mio = 1usize << 20;
        let ((), pic) = pic_tenu(|| {
            drop(std::hint::black_box(vec![0u8; 3 * mio]));
            let garde = std::hint::black_box(vec![0u8; 2 * mio]);
            let mut grandit = std::hint::black_box(vec![0u8; mio]);
            grandit.reserve_exact(mio);
            drop(std::hint::black_box((garde, grandit)));
        });
        assert!((5 * mio..5 * mio + 4096).contains(&pic), "{pic}");
        assert_eq!(pic_tenu(|| ()).1, 0);
    }

    /// Le harness doit VOIR une allocation hors plafond, sinon toutes les campagnes mentent.
    #[test]
    fn c9_le_compteur_voit_une_grosse_allocation() {
        let (v, pic) = plus_grande_allocation(|| vec![0u8; 3 * 1024 * 1024]);
        assert_eq!(v.len(), 3 * 1024 * 1024);
        assert!(pic >= 3 * 1024 * 1024, "pic mesuré {pic}");
        let (_, petit) = plus_grande_allocation(|| 1 + 1);
        assert!(petit < 1024, "rien d'alloué, pic {petit}");
    }

    #[test]
    fn c9_le_harness_attrape_panique_invariant_et_allocation() {
        let g = vec![vec![1u8, 2, 3]];
        let panique = std::panic::catch_unwind(|| campagne("t-panique", 1, &g, 5, &[], 1 << 20, |o| if o.len() < 10 { panic!("boum") } else { Ok(()) }));
        assert!(panique.is_err());
        let invariant = std::panic::catch_unwind(|| campagne("t-invariant", 1, &g, 5, &[], 1 << 20, |_| Err("non".into())));
        assert!(invariant.is_err());
        let alloc = std::panic::catch_unwind(|| campagne("t-alloc", 1, &g, 5, &[], 1024, |_| {
            std::hint::black_box(vec![0u8; 1 << 20]);
            Ok(())
        }));
        assert!(alloc.is_err());
        let ok = campagne("t-ok", 1, &g, 50, &[], 1 << 20, |_| Ok(()));
        assert_eq!(ok.entrees, 51);
    }

    #[test]
    fn c9_les_mutations_sont_rejouables_et_variees() {
        let g = b"\x00\x05hello\x00\x00\x00\x03abc".to_vec();
        let serie = |s| {
            let mut a = Alea::new(s);
            (0..200).map(|_| muter(&mut a, &g, &[512 * 1024])).collect::<Vec<_>>()
        };
        assert_eq!(serie(7), serie(7), "même graine, mêmes entrées");
        let s = serie(7);
        let distinctes: std::collections::HashSet<_> = s.iter().collect();
        assert!(distinctes.len() > 150, "{} entrées distinctes sur 200", distinctes.len());
        assert!(s.iter().any(|v| v.len() < g.len()) && s.iter().any(|v| v.len() > g.len()));
    }
}

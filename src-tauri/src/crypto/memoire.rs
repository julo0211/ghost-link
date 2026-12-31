//! Où vivent les octets d'un `Secret` : des pages verrouillées, réservées à cet usage.
//!
//! Sous pression, Windows recopie dans son fichier d'échange (`pagefile.sys`) les pages de mémoire qui
//! servent peu : la clé du coffre pourrait y rester lisible bien après la fermeture de l'application.
//! Une page verrouillée (`VirtualLock`) n'y est pas écrite tant qu'elle l'est.
//!
//! - Un BLOC : quatre pages demandées à Windows (`VirtualAlloc`), verrouillées, puis découpées en cases de
//!   taille fixe. Un bloc de plus quand toutes les cases sont prises, jusqu'au plafond (`BLOCS_MAX`).
//! - Une CASE : un seul secret, effacée AVANT d'être rendue. Une case libre est donc toujours à zéro.
//! - Windows ne compte pas les verrous d'une page : un seul `VirtualUnlock` la découvre, quels que soient les
//!   secrets qui y vivent encore. Aucun bloc n'est donc déverrouillé ni rendu : 128 Kio au plus, gardés
//!   jusqu'à la fin du processus, qui ne contiennent que des secrets.
//! - Verrou refusé (Windows limite ce qu'un processus verrouille) ou plafond atteint : le secret vit dans la
//!   mémoire ordinaire, effacé pareil, et le Journal le dit une fois (`premier_refus`).
//!
//! Ce que ces pages ne couvrent pas (veille prolongée, pile, interface, clés gardées par les crates) est
//! écrit dans `docs/securite/donnees-au-repos-v1.md`. Hors Windows : mémoire ordinaire.

use std::io;
use std::ptr::NonNull;
use std::sync::Mutex;
use tokio::sync::SetOnce;
use zeroize::{Zeroize, Zeroizing};

/// Le plus grand secret de l'application fait 128 octets ; un plus grand ne compile pas (`Octets::dans`).
const CASE: usize = 128;
/// Quatre pages de 4 Kio.
const BLOC: usize = 16 * 1024;
const CASES: usize = BLOC / CASE;
/// 32 pages, 1 024 secrets. Windows laisse un processus en verrouiller 44 sans rien régler (mesuré) : le
/// plafond y tient, avec une marge pour le reste du processus.
const BLOCS_MAX: usize = 8;

const _: () = assert!(CASES == u128::BITS as usize, "un bit par case dans `Bloc::libres`");

static RESERVE: Reserve = Reserve::new(BLOCS_MAX, bloc_verrouille);

/// `BLOC` octets à zéro que Windows garde en mémoire vive.
#[cfg(windows)]
fn bloc_verrouille() -> io::Result<NonNull<u8>> {
    use windows_sys::Win32::System::Memory::{VirtualAlloc, VirtualFree, VirtualLock, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE};
    // SAFETY : des pages neuves, à l'adresse que Windows choisit ; rien d'existant n'est touché.
    let p = unsafe { VirtualAlloc(std::ptr::null(), BLOC, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
    let Some(bloc) = NonNull::new(p.cast()) else { return Err(io::Error::last_os_error()) };
    // SAFETY : les `BLOC` octets engagés juste au-dessus.
    if unsafe { VirtualLock(p, BLOC) } == 0 {
        let e = io::Error::last_os_error();
        // SAFETY : `p` vient de `VirtualAlloc` et n'a été donné à personne : aucun secret n'y a vécu.
        unsafe { VirtualFree(p, 0, MEM_RELEASE) };
        return Err(e);
    }
    Ok(bloc)
}

#[cfg(not(windows))]
fn bloc_verrouille() -> io::Result<NonNull<u8>> {
    Err(io::ErrorKind::Unsupported.into())
}

struct Bloc {
    base: NonNull<u8>,
    /// Un bit par case, à 1 quand elle est libre.
    libres: u128,
}

// SAFETY : `base` désigne de la mémoire du processus, jamais rendue, que tout fil peut lire et écrire.
unsafe impl Send for Bloc {}

struct Reserve {
    /// Remplis dans l'ordre, jamais retirés.
    blocs: Mutex<[Option<Bloc>; BLOCS_MAX]>,
    plafond: usize,
    /// Un bloc de plus, à zéro ; les tests en posent un qui refuse.
    bloc_neuf: fn() -> io::Result<NonNull<u8>>,
    /// Le premier secret mis dans la mémoire ordinaire, et pourquoi : l'avis du Journal.
    refus: SetOnce<String>,
}

impl Reserve {
    const fn new(plafond: usize, bloc_neuf: fn() -> io::Result<NonNull<u8>>) -> Self {
        Self { blocs: Mutex::new([const { None }; BLOCS_MAX]), plafond, bloc_neuf, refus: SetOnce::const_new() }
    }

    /// Une case à zéro. Échoue au plafond, ou si Windows refuse de verrouiller un bloc de plus : la même
    /// question lui sera reposée au prochain secret.
    fn prendre(&'static self) -> io::Result<Case> {
        let mut blocs = self.blocs.lock().unwrap_or_else(|e| e.into_inner());
        for place in blocs.iter_mut().take(self.plafond) {
            let bloc = match place {
                Some(b) => b,
                None => place.insert(Bloc { base: (self.bloc_neuf)()?, libres: u128::MAX }),
            };
            if bloc.libres != 0 {
                let rang = bloc.libres.trailing_zeros() as usize;
                bloc.libres &= !(1 << rang);
                // SAFETY : `rang` < `CASES`, la case est donc dans le bloc.
                return Ok(Case { p: unsafe { bloc.base.add(rang * CASE) }, reserve: self });
            }
        }
        Err(io::Error::other(format!("plus de {} secrets à la fois", self.plafond * CASES)))
    }

    /// `p` : une case prise ici, déjà effacée.
    fn rendre(&self, p: NonNull<u8>) {
        let mut blocs = self.blocs.lock().unwrap_or_else(|e| e.into_inner());
        let ecart = |b: &Bloc| p.addr().get().wrapping_sub(b.base.addr().get());
        if let Some(b) = blocs.iter_mut().flatten().find(|b| ecart(b) < BLOC) {
            b.libres |= 1 << (ecart(b) / CASE);
        }
    }
}

/// Attend qu'un secret ait dû vivre dans la mémoire ordinaire, et rend l'avis à écrire au Journal : un seul
/// par lancement, pour le premier refus.
pub(crate) async fn premier_refus() -> &'static str {
    RESERVE.refus.wait().await
}

/// Une case prise, à ce seul propriétaire jusqu'à sa destruction.
pub(super) struct Case {
    p: NonNull<u8>,
    reserve: &'static Reserve,
}

// SAFETY : personne d'autre n'a cette case, et sa mémoire, celle du processus, n'est jamais rendue. Partagée,
// elle ne donne que des lectures (`Octets::lire`) ; écrire demande `&mut`.
unsafe impl Send for Case {}
unsafe impl Sync for Case {}

impl Drop for Case {
    fn drop(&mut self) {
        // SAFETY : les `CASE` octets sont encore à nous seuls ; `&mut self` exclut tout emprunt en cours.
        unsafe { std::slice::from_raw_parts_mut(self.p.as_ptr(), CASE) }.zeroize();
        self.reserve.rendre(self.p);
    }
}

/// Les octets d'un `Secret` : à zéro à la naissance, effacés à la destruction.
pub(super) enum Octets<const N: usize> {
    Verrouilles(Case),
    Ordinaires(Box<Zeroizing<[u8; N]>>),
}

impl<const N: usize> Octets<N> {
    pub(super) fn neufs() -> Self {
        if cfg!(windows) {
            Self::dans(&RESERVE)
        } else {
            Self::ordinaires()
        }
    }

    fn dans(reserve: &'static Reserve) -> Self {
        const { assert!(N <= CASE, "secret plus grand qu'une case") };
        match reserve.prendre() {
            Ok(case) => Self::Verrouilles(case),
            Err(raison) => {
                if !reserve.refus.initialized() {
                    let _ = reserve.refus.set(format!(
                        "Une partie de tes clés n'a pas pu être verrouillée en mémoire ({raison}). ghost link marche \
                         pareil, mais Windows peut écrire ces clés dans son fichier d'échange. Un disque chiffré les y \
                         protège quand le PC est éteint : voir « Ce PC » dans les Réglages."
                    ));
                }
                Self::ordinaires()
            }
        }
    }

    fn ordinaires() -> Self {
        Self::Ordinaires(Box::new(Zeroizing::new([0; N])))
    }

    pub(super) fn lire(&self) -> &[u8; N] {
        match self {
            // SAFETY : au plus `CASE` octets (vérifié par `dans`), à nous seuls, toujours initialisés ; `&self`
            // interdit d'y écrire le temps de l'emprunt.
            Self::Verrouilles(c) => unsafe { c.p.cast::<[u8; N]>().as_ref() },
            Self::Ordinaires(b) => b,
        }
    }

    pub(super) fn ecrire(&mut self) -> &mut [u8; N] {
        match self {
            // SAFETY : comme `lire` ; `&mut self` exclut tout autre emprunt.
            Self::Verrouilles(c) => unsafe { c.p.cast::<[u8; N]>().as_mut() },
            Self::Ordinaires(b) => b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Secret;
    use crate::fuzz::{blocs_rendus_avec, Alea};
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    /// Une réserve à part : la vraie sert à tous les tests en même temps.
    fn reserve(plafond: usize, bloc_neuf: fn() -> io::Result<NonNull<u8>>) -> &'static Reserve {
        Box::leak(Box::new(Reserve::new(plafond, bloc_neuf)))
    }

    /// Un bloc à zéro, aligné comme des pages mais sans verrou : rien n'est pris au quota du processus.
    fn bloc_sans_verrou() -> io::Result<NonNull<u8>> {
        #[repr(align(4096))]
        struct Pages([u8; BLOC]);
        Ok(NonNull::from(&mut Box::leak(Box::new(Pages([0; BLOC]))).0).cast())
    }

    fn quota_atteint() -> io::Result<NonNull<u8>> {
        Err(io::Error::from_raw_os_error(1453)) // ERROR_WORKING_SET_QUOTA
    }

    fn en_case<const N: usize>(o: &Octets<N>) -> bool {
        matches!(o, Octets::Verrouilles(_))
    }

    /// Chaque fil tient à lui seul plus de secrets que la réserve n'a de cases : le plafond sert, même si la
    /// machine fait passer les fils l'un après l'autre.
    #[test]
    fn deux_secrets_vivants_n_ont_jamais_la_meme_case() {
        const TENUS: usize = 2 * CASES + 50;
        let r = reserve(2, bloc_sans_verrou);
        let vivantes = Mutex::new(HashSet::new());
        let (cases, ailleurs) = (AtomicUsize::new(0), AtomicUsize::new(0));
        std::thread::scope(|s| {
            for fil in 1..=8u64 {
                let (vivantes, cases, ailleurs) = (&vivantes, &cases, &ailleurs);
                s.spawn(move || {
                    let adresse = |o: &Octets<128>| o.lire().as_ptr() as usize;
                    // Retirée de la liste AVANT d'être rendue : un autre peut la reprendre aussitôt.
                    let rendre = |(o, marque): (Octets<128>, [u8; 8])| {
                        assert!(o.lire().chunks_exact(8).all(|m| m == marque), "case écrite par un autre");
                        assert!(vivantes.lock().unwrap().remove(&adresse(&o)));
                    };
                    let mut hasard = Alea::new(fil);
                    let mut tenus = Vec::new();
                    for tour in 0..20_000u64 {
                        if tenus.len() < TENUS && hasard.sous(3) > 0 {
                            let mut o = Octets::<128>::dans(r);
                            assert_eq!(o.lire(), &[0; 128], "case donnée sans être à zéro");
                            assert!(vivantes.lock().unwrap().insert(adresse(&o)), "case donnée deux fois");
                            let marque = ((fil << 32) | tour).to_le_bytes();
                            o.ecrire().chunks_exact_mut(8).for_each(|m| m.copy_from_slice(&marque));
                            if en_case(&o) { cases } else { ailleurs }.fetch_add(1, SeqCst);
                            tenus.push((o, marque));
                        } else if !tenus.is_empty() {
                            rendre(tenus.swap_remove(hasard.sous(tenus.len())));
                        }
                    }
                    tenus.into_iter().for_each(rendre);
                });
            }
        });
        let (cases, ailleurs) = (cases.into_inner(), ailleurs.into_inner());
        assert!(cases > 2_000 && ailleurs > 100, "réserve ou plafond peu exercés : {cases} cases, {ailleurs} ailleurs");
    }

    #[test]
    fn une_case_rendue_est_a_zero() {
        let r = reserve(1, bloc_sans_verrou);
        let mut o = Octets::<128>::dans(r);
        assert!(en_case(&o));
        o.ecrire().fill(0xA5);
        let p = o.lire().as_ptr();
        drop(o);
        // SAFETY : un bloc n'est jamais rendu, et cette réserve n'a pas d'autre utilisateur.
        assert_eq!(unsafe { std::slice::from_raw_parts(p, CASE) }, [0; CASE]);
    }

    #[test]
    fn les_cases_d_un_bloc_sont_alignees_et_ne_se_touchent_pas() {
        let r = reserve(1, bloc_sans_verrou);
        let tous: Vec<Octets<128>> = (0..CASES).map(|_| Octets::dans(r)).collect();
        assert!(tous.iter().all(en_case));
        let mut adresses: Vec<usize> = tous.iter().map(|o| o.lire().as_ptr() as usize).collect();
        adresses.sort_unstable();
        assert!(adresses.iter().all(|a| a % CASE == 0), "case non alignée : à cheval sur deux pages");
        assert!(adresses.windows(2).all(|v| v[1] - v[0] == CASE), "trou ou recouvrement");
    }

    #[test]
    fn un_bloc_de_plus_quand_tout_est_pris_puis_le_plafond() {
        static BLOCS: AtomicUsize = AtomicUsize::new(0);
        let r = reserve(2, || {
            BLOCS.fetch_add(1, SeqCst);
            bloc_sans_verrou()
        });
        let numerote = |i: usize| {
            let mut o = Octets::<32>::dans(r);
            o.ecrire()[..8].copy_from_slice(&i.to_le_bytes());
            o
        };
        let mut tous: Vec<_> = (0..CASES).map(numerote).collect();
        assert_eq!(BLOCS.load(SeqCst), 1);
        tous.extend((CASES..2 * CASES).map(numerote));
        assert_eq!((BLOCS.load(SeqCst), r.refus.get()), (2, None));
        // Au plafond : 50 secrets de plus vivent ailleurs, et rien n'est perdu.
        tous.extend((2 * CASES..2 * CASES + 50).map(numerote));
        assert_eq!(BLOCS.load(SeqCst), 2);
        assert!(tous.iter().enumerate().all(|(i, o)| en_case(o) == (i < 2 * CASES) && o.lire()[..8] == i.to_le_bytes()));
        assert!(r.refus.get().is_some_and(|dit| dit.contains("256")), "{:?}", r.refus.get());
        // Une case rendue ressert.
        tous.swap_remove(7);
        assert!(en_case(&numerote(0)));
        assert_eq!(BLOCS.load(SeqCst), 2);
    }

    #[test]
    fn verrou_refuse_le_secret_vit_quand_meme_et_c_est_dit_une_fois() {
        let r = reserve(BLOCS_MAX, quota_atteint);
        let mut o = Octets::<32>::dans(r);
        assert!(!en_case(&o));
        assert_eq!(o.lire(), &[0; 32]);
        o.ecrire().fill(7);
        assert_eq!(o.lire(), &[7; 32]);
        let dit = r.refus.get().expect("refus passé sous silence").clone();
        assert!(dit.contains("1453"), "{dit}");
        let autres: Vec<Octets<64>> = (0..500).map(|_| Octets::dans(r)).collect();
        assert!(!autres.iter().any(en_case));
        assert_eq!(r.refus.get(), Some(&dit));
    }

    #[test]
    fn un_refus_passager_n_est_pas_definitif() {
        static REFUSE: AtomicBool = AtomicBool::new(true);
        let r = reserve(1, || if REFUSE.load(SeqCst) { quota_atteint() } else { bloc_sans_verrou() });
        assert!(!en_case(&Octets::<32>::dans(r)));
        REFUSE.store(false, SeqCst);
        let tous: Vec<Octets<32>> = (0..CASES).map(|_| Octets::dans(r)).collect();
        assert!(tous.iter().all(en_case), "le bloc refusé a compté dans le plafond");
    }

    /// Effacé avant d'être rendu à l'allocateur, comme dans une case.
    #[test]
    fn un_secret_en_memoire_ordinaire_est_efface_a_la_fin() {
        const MARQUE: [u8; 8] = *b"\xB5secret\xB5";
        let r = reserve(BLOCS_MAX, quota_atteint);
        let ((), temoin) = blocs_rendus_avec(MARQUE, || drop(std::hint::black_box(Box::new(MARQUE))));
        assert_eq!(temoin, 1, "témoin : une boîte ordinaire garde ses octets");
        let ((), restes) = blocs_rendus_avec(MARQUE, || {
            let mut o = Octets::<32>::dans(r);
            assert!(!en_case(&o));
            o.ecrire()[8..16].copy_from_slice(&MARQUE);
        });
        assert_eq!(restes, 0);
    }

    #[tokio::test]
    async fn le_premier_refus_se_dit_a_qui_l_attend_et_a_qui_arrive_apres() {
        let r = reserve(BLOCS_MAX, quota_atteint);
        let attente = tokio::spawn(r.refus.wait());
        tokio::task::yield_now().await;
        assert!(!attente.is_finished(), "refus annoncé alors que tout va bien");
        drop(Octets::<32>::dans(r));
        let dit = tokio::time::timeout(std::time::Duration::from_secs(10), attente).await.expect("jamais dit").unwrap();
        assert_eq!(r.refus.wait().await, dit);
    }

    #[cfg(windows)]
    mod vraies_pages {
        use super::*;
        use windows_sys::Win32::System::Memory::VirtualUnlock;
        use windows_sys::Win32::System::ProcessStatus::{K32EmptyWorkingSet, K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_BLOCK, PSAPI_WORKING_SET_EX_INFORMATION};
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        /// Ce que Windows dit de la page de cet octet : (présente en mémoire vive, verrouillée).
        fn page(p: *const u8) -> (bool, bool) {
            let mut i = PSAPI_WORKING_SET_EX_INFORMATION { VirtualAddress: p.cast_mut().cast(), VirtualAttributes: PSAPI_WORKING_SET_EX_BLOCK { Flags: 0 } };
            // SAFETY : `i` a la taille annoncée ; `p` n'est pas lu, Windows décrit seulement sa page.
            let lu = unsafe { K32QueryWorkingSetEx(GetCurrentProcess(), (&raw mut i).cast(), size_of_val(&i) as u32) };
            assert_ne!(lu, 0, "{}", io::Error::last_os_error());
            // SAFETY : toutes les vues de cette union sont des entiers.
            let drapeaux = unsafe { i.VirtualAttributes.Flags };
            // Le bit 22 (« Locked ») n'a de sens que si le bit 0 (« Valid ») est mis.
            let presente = drapeaux & 1 != 0;
            (presente, presente && drapeaux >> 22 & 1 != 0)
        }

        fn verrouille<const N: usize>(s: &Secret<N>) -> bool {
            [&s.octets()[0], &s.octets()[N - 1]].into_iter().all(|o| page(o) == (true, true))
        }

        /// Relance CE test, seul, dans un processus neuf : la vraie réserve et le quota de pages verrouillées
        /// n'y servent qu'à lui. Rend `true` dans ce processus-là, `false` ici une fois l'autre réussi.
        fn seul_dans_un_processus_neuf(nom: &str) -> bool {
            const MARQUE: &str = "GHOSTLINK_TEST_MEMOIRE";
            if std::env::var_os(MARQUE).is_some() {
                return true;
            }
            let test = format!("{}::{nom}", module_path!().split_once("::").unwrap().1);
            let o = std::process::Command::new(std::env::current_exe().unwrap()).args([&test, "--exact", "--nocapture"]).env(MARQUE, "1").output().unwrap();
            let dit = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            assert!(o.status.success() && dit.contains("1 passed"), "processus neuf : {dit}");
            false
        }

        /// Sans rien régler, Windows accepte tout le plafond : sinon `BLOCS_MAX` promettrait des pages qu'il
        /// refuse. Le secret de trop vit ailleurs, et une place rendue ressert.
        #[test]
        fn tout_le_plafond_se_verrouille_dans_un_processus_neuf() {
            if !seul_dans_un_processus_neuf("tout_le_plafond_se_verrouille_dans_un_processus_neuf") {
                return;
            }
            let mut tous: Vec<Secret<128>> = (0..BLOCS_MAX * CASES).map(|_| Secret::aleatoire()).collect();
            let dehors = tous.iter().filter(|s| !verrouille(s)).count();
            assert_eq!((dehors, RESERVE.refus.get()), (0, None), "secrets hors des pages verrouillées");
            let de_trop = Secret::<32>::aleatoire();
            assert!(!verrouille(&de_trop), "témoin : la mémoire ordinaire n'est pas verrouillée");
            assert!(RESERVE.refus.get().is_some_and(|dit| dit.contains("1024")), "{:?}", RESERVE.refus.get());
            tous.pop();
            assert!(verrouille(&Secret::<32>::aleatoire()));
        }

        /// Le vrai refus de Windows, quand le reste du processus a pris tout le quota.
        #[test]
        fn quota_epuise_les_secrets_vivent_quand_meme() {
            if !seul_dans_un_processus_neuf("quota_epuise_les_secrets_vivent_quand_meme") {
                return;
            }
            let pris: Vec<_> = std::iter::from_fn(|| bloc_verrouille().ok()).take(1_000).collect();
            assert!(pris.len() < 1_000, "Windows ne refuse rien : ce test n'exerce plus le refus");
            let a = Secret::<32>::aleatoire();
            let b = Secret::<32>::depuis(a.octets()).unwrap();
            assert!(a.egal(&b) && !verrouille(&a) && !verrouille(&b));
            let dit = RESERVE.refus.get().expect("refus passé sous silence");
            assert!(dit.contains("1453"), "{dit}");
            // Le quota se libère : les secrets suivants retrouvent des pages verrouillées.
            // SAFETY : un des blocs verrouillés ci-dessus, vide.
            assert_ne!(unsafe { VirtualUnlock(pris[0].as_ptr().cast(), BLOC) }, 0);
            assert!(verrouille(&Secret::<32>::aleatoire()));
        }

        /// Ce que vaut le verrou : quand Windows reprend toutes les pages qu'il peut au processus, celle d'un
        /// secret reste en mémoire vive, une page ordinaire non.
        #[test]
        fn la_page_d_un_secret_reste_quand_windows_reprend_les_autres() {
            if !seul_dans_un_processus_neuf("la_page_d_un_secret_reste_quand_windows_reprend_les_autres") {
                return;
            }
            let secret = Secret::<32>::aleatoire();
            let ordinaire = bloc_sans_verrou().unwrap().as_ptr();
            // SAFETY : un octet d'un bloc à nous, jamais rendu.
            unsafe { ordinaire.write(1) };
            assert_eq!((page(secret.octets().as_ptr()), page(ordinaire)), ((true, true), (true, false)));
            // SAFETY : pas de pointeur ; Windows ne reprend que les pages non verrouillées de ce processus.
            assert_ne!(unsafe { K32EmptyWorkingSet(GetCurrentProcess()) }, 0);
            assert_eq!((page(secret.octets().as_ptr()), page(ordinaire)), ((true, true), (false, false)));
        }
    }
}

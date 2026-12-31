//! Couche 7 : fermeture de la fenêtre en deux temps. L'UI regroupe ses écritures au coffre ; fermer
//! tout de suite perdrait les dernières. La fenêtre attend donc que l'UI ait fini, mais pas
//! indéfiniment : une interface plantée ne doit pas empêcher de quitter.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Sans réponse de l'UI, la fenêtre se ferme quand même.
pub const DELAI: Duration = Duration::from_secs(3);

#[derive(Default)]
pub struct Fermeture {
    dernier: AtomicU64,
    /// Demande en attente de l'UI, 0 s'il n'y en a pas.
    en_attente: AtomicU64,
}

impl Fermeture {
    /// Clic sur la croix. `Some` : la fenêtre attend l'UI. `None` : elle attendait déjà, ce deuxième
    /// clic la ferme.
    pub fn demander(&self) -> Option<u64> {
        let n = self.dernier.fetch_add(1, Ordering::SeqCst) + 1;
        self.en_attente.compare_exchange(0, n, Ordering::SeqCst, Ordering::SeqCst).is_ok().then_some(n)
    }

    /// L'UI pose une question à l'utilisateur : cette demande ne se fermera plus d'elle-même.
    pub fn retenir(&self) {
        self.en_attente.store(0, Ordering::SeqCst);
    }

    /// Le délai de cette demande est écoulé et l'UI n'a rien dit.
    pub fn sans_reponse(&self, demande: u64) -> bool {
        self.en_attente.load(Ordering::SeqCst) == demande
    }
}

#[cfg(test)]
mod tests {
    use super::Fermeture;

    #[test]
    fn p7_la_fenetre_attend_l_ui_mais_un_deuxieme_clic_la_ferme() {
        let f = Fermeture::default();
        let n = f.demander().expect("premier clic : on attend l'UI");
        assert!(f.demander().is_none(), "deuxième clic : on ferme");
        assert!(f.sans_reponse(n), "l'UI n'a rien dit : le délai ferme");
    }

    #[test]
    fn p7_une_fermeture_retenue_ne_se_fait_plus_seule() {
        let f = Fermeture::default();
        let n = f.demander().unwrap();
        f.retenir();
        assert!(!f.sans_reponse(n), "l'UI pose une question");
        // L'utilisateur a annulé, puis referme plus tard : une nouvelle demande, avec son propre délai.
        let m = f.demander().expect("de nouveau le premier clic");
        assert!(!f.sans_reponse(n) && f.sans_reponse(m));
    }
}

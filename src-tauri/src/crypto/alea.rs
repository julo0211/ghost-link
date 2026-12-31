//! Hasard du système d'exploitation (getrandom : `ProcessPrng` sous Windows).
//! Un générateur du système en panne ARRÊTE l'opération : jamais de clé faible, jamais de repli.

#![forbid(unsafe_code)]

/// Générateur pour les crates RustCrypto et dalek (rand_core 0.10).
pub(crate) fn alea() -> rand_core::UnwrapErr<getrandom::SysRng> {
    rand_core::UnwrapErr(getrandom::SysRng)
}

/// Remplit `tampon` avec le hasard du système.
pub(crate) fn remplir(tampon: &mut [u8]) {
    getrandom::fill(tampon).expect("générateur aléatoire du système indisponible");
}

/// Adaptateur rand_core 0.6 : classic-mceliece-rust 3.1 attend un générateur rand 0.8.
pub(crate) struct Alea06;

impl rand_core_06::RngCore for Alea06 {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        remplir(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        remplir(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        remplir(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        remplir(dest);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for Alea06 {}

/// Flux DÉTERMINISTE sous une graine de 32 octets (rand_core 0.6) : bloc i = KDF(« alea/v1/flux »,
/// graine ‖ i), 64 octets. Sert UNIQUEMENT à regénérer une clé McEliece depuis la sauvegarde de
/// secours (couche 7) : la même graine redonne la même clé. Jamais pour du hasard frais.
pub(crate) struct FluxDeGraine {
    graine: super::Secret<32>,
    bloc: u64,
    tampon: zeroize::Zeroizing<[u8; 64]>,
    pos: usize,
}

impl FluxDeGraine {
    pub(crate) fn new(graine: &super::Secret<32>) -> Self {
        let graine = super::Secret::depuis(graine.octets()).expect("32 octets");
        Self { graine, bloc: 0, tampon: zeroize::Zeroizing::new([0u8; 64]), pos: 64 }
    }
}

impl rand_core_06::RngCore for FluxDeGraine {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for o in dest.iter_mut() {
            if self.pos == 64 {
                let i = self.bloc.to_be_bytes();
                super::kdf::deriver("alea/v1/flux", b"", &[&self.graine.octets()[..], &i], &mut self.tampon[..]);
                self.bloc = self.bloc.checked_add(1).expect("flux épuisé");
                self.pos = 0;
            }
            *o = self.tampon[self.pos];
            self.pos += 1;
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core_06::CryptoRng for FluxDeGraine {}

#[cfg(test)]
mod tests {
    #[test]
    fn p4_deux_tirages_du_systeme_different() {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        super::remplir(&mut a);
        super::remplir(&mut b);
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn p4_l_adaptateur_rand_0_6_tire_du_hasard() {
        use rand_core_06::RngCore;
        let mut r = super::Alea06;
        let mut a = [0u8; 64];
        r.fill_bytes(&mut a);
        assert_ne!(a, [0u8; 64]);
        assert_ne!(r.next_u64(), r.next_u64());
    }
}

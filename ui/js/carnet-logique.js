// Couche 7 : le carnet de l'UI (amis, groupes, surnoms, votes de kick…) vit dans le coffre,
// chiffré au repos, et plus en clair dans le stockage local de la WebView. Logique pure : le
// stockage local, le coffre et la minuterie sont injectés (tests Node sur le JS compilé).
//
// Trois modes :
// - « local »   : pas de coffre. Tout reste dans le stockage local, comme avant.
// - « memoire » : coffre verrouillé (ou illisible). Le graphe social est caché ; ce qui s'écrit
//                 pendant la session reste en mémoire et n'est JAMAIS écrit (ni en clair, ni au
//                 coffre) : l'ouverture recharge l'UI sur le carnet du coffre.
// - « coffre »  : coffre ouvert. Les clés sensibles vivent en mémoire et partent au coffre
//                 (écritures regroupées). L'ancien stockage local y entre une fois, puis s'efface.
/** Ce qui dit QUI l'utilisateur fréquente : dans le coffre dès qu'il existe. L'apparence, les
 *  périphériques audio et les réglages techniques restent dans le stockage local. */
export const CLES_SENSIBLES = [
    "ghostlink_name",
    "ghostlink_friends",
    "ghostlink_groups",
    "ghostlink_onlyfriends",
    "ghostlink_aliases",
    "ghostlink_pinv",
    "ghostlink_declined",
    "ghostlink_kicked",
    "ghostlink_myvotes",
    "ghostlink_pending_freq_out",
    "ghostlink_pending_faccept",
    "ghostlink_gains",
    "ghostlink_sgains",
];
const SENSIBLES = new Set(CLES_SENSIBLES);
export function estSensible(cle) {
    return SENSIBLES.has(cle);
}
/** Relit le carnet gardé par le coffre : un objet JSON de chaînes (vide s'il n'a jamais été
 *  écrit). Toute autre forme lève : un carnet que l'on ne comprend pas ne doit pas être écrasé. */
export function lireCarnet(brut) {
    const m = new Map();
    if (brut === "")
        return m;
    const v = JSON.parse(brut);
    if (typeof v !== "object" || v === null || Array.isArray(v))
        throw new Error("le carnet n'est pas un objet");
    for (const [k, x] of Object.entries(v)) {
        if (typeof x !== "string")
            throw new Error("valeur non textuelle pour « " + k + " »");
        m.set(k, x);
    }
    return m;
}
/** JSON stable (clés triées) : deux carnets égaux s'écrivent pareil, ce qui évite de réécrire le
 *  coffre (plus d'un Mo) pour rien. Objet sans prototype : une clé « __proto__ » reste une donnée. */
export function ecrireCarnet(m) {
    const o = Object.create(null);
    for (const k of [...m.keys()].sort())
        o[k] = m.get(k);
    return JSON.stringify(o);
}
/** « Amis uniquement » au démarrage : la valeur à imposer à Rust, ou `null` pour relire la sienne.
 *  Sans coffre, un choix du stockage local l'emporte (il peut dater d'avant access.json). Avec un
 *  coffre, c'est Rust qui fait foi : la copie du carnet peut venir d'une sauvegarde plus ancienne,
 *  et la pousser relâcherait en silence un réglage resté actif à la restauration. */
export function amisUniquementImpose(mode, brut) {
    return mode === "local" && brut !== null ? brut === "1" : null;
}
/** Délai de regroupement des écritures au coffre. */
export const DELAI_ECRITURE_MS = 800;
export function creerStockage(d) {
    // Avant `preparer`, rien de sensible ne se lit ni ne s'écrit en clair.
    let mode = "memoire";
    const carnet = new Map();
    /** Dernier carnet que le coffre a confirmé. */
    let ecrit = "";
    let minuterie = null;
    let chaine = Promise.resolve();
    /** Une purge du stockage local aura lieu au prochain lancement : les préférences à rendre
     *  suivent les changements jusque-là. `rendues` : les dernières confirmées. */
    let purge = false;
    let rendues = "";
    let perteSignalee = false;
    function anciens() {
        const m = new Map();
        for (const k of CLES_SENSIBLES) {
            const v = d.local.getItem(k);
            if (v !== null)
                m.set(k, v);
        }
        return m;
    }
    async function persister() {
        if (purge)
            await demanderPurge();
        if (mode !== "coffre")
            return true;
        const json = ecrireCarnet(carnet);
        if (json === ecrit)
            return true;
        try {
            await d.ecrire(json);
            ecrit = json;
            return true;
        }
        catch (e) {
            d.signaler("⚠️ Carnet non enregistré dans le coffre (" + String(e) + ") : tes derniers changements d'amis ou de groupes seront perdus à la fermeture si cela continue.");
            return false;
        }
    }
    async function demanderPurge() {
        const m = new Map();
        for (const k of d.clesLocales()) {
            const v = d.local.getItem(k);
            if (!estSensible(k) && v !== null)
                m.set(k, v);
        }
        const json = ecrireCarnet(m);
        if (json === rendues)
            return true;
        try {
            await d.purgerAuLancement(json);
            rendues = json;
            return true;
        }
        catch (e) {
            d.signaler("⚠️ L'ancienne copie en clair de tes amis et de tes groupes n'a pas pu être effacée de ce PC (" + String(e) + ") : nouvel essai à la prochaine ouverture du coffre.");
            return false;
        }
    }
    /** Coffre pas ouvert : ce qui s'écrit ne survivra pas à son ouverture. Dit une fois, au premier
     *  changement, au lieu de laisser croire que c'est enregistré. */
    function signalerPerte(cle, valeur) {
        if (perteSignalee || (carnet.get(cle) ?? null) === valeur)
            return;
        perteSignalee = true;
        d.signaler("⚠️ Ton coffre n'est pas ouvert : ce changement (amis, groupes, surnoms, nom, réglages d'accès) ne sera PAS gardé. Refais-le une fois ton coffre ouvert.");
    }
    // Une écriture à la fois, dans l'ordre : un carnet plus ancien n'écrase jamais un plus récent.
    function vider() {
        if (minuterie !== null) {
            d.annuler(minuterie);
            minuterie = null;
        }
        const p = chaine.then(persister);
        chaine = p.catch(() => undefined);
        return p;
    }
    function planifierEcriture() {
        if (minuterie !== null)
            d.annuler(minuterie);
        minuterie = d.planifier(() => {
            minuterie = null;
            void vider();
        }, DELAI_ECRITURE_MS);
    }
    const stock = {
        getItem(cle) {
            if (mode !== "local" && estSensible(cle))
                return carnet.get(cle) ?? null;
            return d.local.getItem(cle);
        },
        setItem(cle, valeur) {
            if (mode !== "local" && estSensible(cle)) {
                if (mode === "memoire")
                    signalerPerte(cle, String(valeur));
                carnet.set(cle, String(valeur));
                if (mode === "coffre")
                    planifierEcriture();
                return;
            }
            d.local.setItem(cle, valeur);
            if (purge)
                planifierEcriture();
        },
        removeItem(cle) {
            if (mode !== "local" && estSensible(cle)) {
                if (mode === "memoire")
                    signalerPerte(cle, null);
                carnet.delete(cle);
                if (mode === "coffre")
                    planifierEcriture();
                return;
            }
            d.local.removeItem(cle);
            if (purge)
                planifierEcriture();
        },
    };
    /** Charge le carnet du coffre par-dessus le nôtre (le coffre gagne). `false` s'il est illisible. */
    async function chargerCarnet() {
        let duCoffre;
        try {
            duCoffre = lireCarnet(await d.lire());
        }
        catch (e) {
            // Ne jamais écraser un carnet que l'on ne sait pas lire : on repasse en mémoire.
            mode = "memoire";
            carnet.clear();
            perteSignalee = true; // déjà dit ici
            d.signaler("⚠️ Carnet du coffre illisible (" + String(e) + ") : tes amis et tes groupes restent cachés, et rien n'est enregistré pour ne pas l'écraser.");
            return false;
        }
        ecrit = ecrireCarnet(duCoffre);
        for (const [k, v] of duCoffre)
            carnet.set(k, v);
        return true;
    }
    /** Passe en mode coffre sur `base` (l'ancien stockage local), charge le carnet du coffre
     *  par-dessus, l'enregistre, puis efface l'ancien stockage local et en fait purger les fichiers
     *  au prochain lancement. Ce qui change pendant la lecture va déjà au carnet, mais seulement pour
     *  une clé que le coffre n'a pas : sur les siennes, sa valeur l'emporte. */
    async function entrerDansLeCoffre() {
        const base = anciens();
        carnet.clear();
        for (const [k, v] of base)
            carnet.set(k, v);
        mode = "coffre";
        // La lecture prend sa place dans la file des écritures. Une écriture demandée avant sa fin
        // (fenêtre quittée, délai passé) l'attend : elle remplacerait le carnet du coffre, jamais lu,
        // par celui-ci, d'ordinaire vide.
        const lecture = chaine.then(chargerCarnet);
        chaine = lecture.catch(() => undefined);
        if (!(await lecture) || !(await vider()) || base.size === 0)
            return;
        // La purge AVANT l'effacement : interrompu entre les deux, tout recommence à la prochaine
        // ouverture. Dans l'autre ordre, plus rien ne dirait qu'il reste des fichiers à purger.
        purge = true;
        if (await demanderPurge())
            for (const k of base.keys())
                d.local.removeItem(k);
    }
    function rendrePreferences(preferences) {
        for (const [k, v] of lireCarnet(preferences))
            if (!estSensible(k))
                d.local.setItem(k, v);
    }
    async function preparer() {
        // Illisible : au pire, la purge rendra des préférences d'affichage un peu anciennes.
        purge = await d.purgeEnAttente().catch(() => false);
        let etat;
        try {
            etat = await d.etatCoffre();
        }
        catch (e) {
            mode = "memoire";
            d.signaler("⚠️ État du coffre illisible (" + String(e) + ") : tes amis et tes groupes restent cachés.");
            return;
        }
        if (etat === "absent")
            mode = "local";
        else if (etat === "ouvert")
            await entrerDansLeCoffre();
        else
            mode = "memoire";
    }
    async function apresOuverture() {
        if (mode === "coffre")
            return false;
        const recharger = mode === "memoire";
        await entrerDansLeCoffre();
        return recharger;
    }
    return { stock, mode: () => mode, rendrePreferences, preparer, apresOuverture, vider };
}

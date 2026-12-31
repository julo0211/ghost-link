// Couche 0 : vérification de ce PC (machine.rs), en lecture seule. Bloc « Ce PC » de Réglages →
// Sécurité et proposition du premier lancement (#machineOffre, zone des bannières). Les ids lus
// ici sont marqués « machine.ts » dans index.html (contrat DOM). La logique sans DOM est dans
// machine-logique.ts. Le texte des constats vient de Rust : textContent seulement.
import { invoke } from "./tauri.js";
import { $, el, log, notifier } from "./dom.js";
import { marqueEtat, montrerOffre, phraseSynthese, texteAvis, trierConstats } from "./machine-logique.js";
function afficher(constats) {
    const liste = $("#machineListe");
    liste.replaceChildren();
    for (const c of trierConstats(constats)) {
        const etat = marqueEtat(c.etat).toLowerCase();
        const ligne = el("div", "machine-ligne " + etat);
        ligne.dataset.id = c.id;
        ligne.append(el("span", "machine-marque " + etat, marqueEtat(c.etat)));
        const texte = el("div", "machine-texte");
        texte.append(el("strong", undefined, c.titre), el("p", "machine-detail", c.detail), el("p", "hint machine-conseil", c.conseil));
        ligne.append(texte);
        liste.append(ligne);
    }
    $("#machineSynthese").textContent = phraseSynthese(constats);
}
/** Une vérification est partie ; le coffre a changé depuis son départ. */
let enCours = false;
let aRefaire = false;
/** Vérifie et affiche. `avis` : au démarrage, un avis (une seule notice) s'il y a une alerte. */
async function verifier(avis) {
    const bouton = $("#btnVerifierMachine");
    enCours = true;
    bouton.disabled = true;
    $("#machineSynthese").textContent = "Vérification…";
    try {
        const constats = await invoke("verifier_machine");
        afficher(constats);
        log("🛡️ Vérification de ce PC : " + phraseSynthese(constats));
        const texte = avis ? texteAvis(constats) : null;
        if (texte)
            notifier(texte);
    }
    catch (e) {
        $("#machineSynthese").textContent = "Vérification impossible : " + e;
        log("Vérification de ce PC impossible : " + e);
        if (avis)
            notifier("Vérification de ce PC impossible : " + e);
    }
    finally {
        enCours = false;
        bouton.disabled = false;
    }
    if (aRefaire) {
        aRefaire = false;
        await verifier(false);
    }
}
/** Le coffre vient d'être créé, ouvert ou mis de côté : une liste déjà affichée dirait encore l'ancien
 *  état (« Pas de coffre »). Sans liste à l'écran, rien à refaire : on ne vérifie pas d'office. */
export function coffreChange() {
    if (enCours)
        aRefaire = true;
    else if ($("#machineListe").childElementCount)
        void verifier(false);
}
function enregistrer(actif) {
    return invoke("regler_verification_machine", { actif }).then(() => log(actif ? "🛡️ Vérification de ce PC à chaque démarrage." : "Vérification de ce PC au démarrage coupée (le bouton « Vérifier maintenant » reste là)."), (e) => {
        notifier("Réglage « vérifier ce PC » : " + e);
        throw e;
    });
}
export function initMachine() {
    const caseVerif = $("#setVerifMachine");
    const offre = $("#machineOffre");
    $("#btnVerifierMachine").onclick = () => void verifier(false);
    caseVerif.onchange = () => {
        const actif = caseVerif.checked;
        // Répondre par la case vaut réponse à la proposition : elle ne doit pas rester à l'écran et
        // venir ensuite écraser ce choix.
        offre.classList.add("hidden");
        enregistrer(actif).catch(() => {
            caseVerif.checked = !actif;
        });
    };
    const repondre = (actif) => {
        const avant = caseVerif.checked;
        offre.classList.add("hidden");
        caseVerif.checked = actif;
        enregistrer(actif).then(() => {
            if (actif)
                void verifier(true);
        }, () => {
            // Réponse non enregistrée : la case redevient ce qu'elle était (après « Non merci », l'inverse de
            // la réponse la cocherait), et la proposition reviendra au prochain lancement : on le dit.
            caseVerif.checked = avant;
            log("Réponse à la proposition « vérifier ce PC » non enregistrée : elle reviendra au prochain démarrage.");
        });
    };
    $("#btnMachineOui").onclick = () => repondre(true);
    $("#btnMachineNon").onclick = () => repondre(false);
    invoke("reglages_securite")
        .then((r) => {
        caseVerif.checked = r.verification_machine === true;
        if (montrerOffre(r.verification_machine))
            offre.classList.remove("hidden");
        else if (r.verification_machine)
            void verifier(true);
    })
        .catch((e) => log("Réglage « vérifier ce PC » illisible : " + e));
}

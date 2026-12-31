// Ce que la bulle d'un message de groupe dit de sa remise. `send_gchat` et `send_gimg` rendent les membres
// reliés qui ne l'ont pas reçu, ou peut-être pas, et une erreur s'il n'est parti chez personne. Logique pure, testée sous Node.
//
// « Relié », pas « en ligne » : un membre en ligne peut ne pas l'être (autre version, amitié à sens unique, pas
// encore appairé alors que je n'accepte que mes amis appairés).
/** Début du texte de net.rs (un test compare les deux) ; Rust y ajoute « appairés seulement » s'il en est la cause. */
export const PERSONNE_RELIEE = "personne d'autre n'est relié à toi";
/** Effectif d'un groupe, moi compris, et combien de ses membres sont reliés à moi. */
export function effectifGroupe(g, relies) {
    const n = g.members.filter((c) => relies.has(c)).length;
    return g.members.length + 1 + " membres · " + (n === 0 ? "aucun relié" : n > 1 ? n + " reliés" : "1 relié") + " à toi";
}
/** Note d'un message parti ; `null` si tous les membres reliés l'ont reçu. */
export function notePertes(p, nom) {
    const noms = (codes) => codes.map((c) => nom(c)).join(", ");
    const dits = [];
    if (p.manques.length)
        dits.push("non reçu par " + noms(p.manques));
    if (p.incertains.length)
        dits.push("peut-être pas reçu par " + noms(p.incertains) + " (liaison coupée avant la réponse)");
    return dits.length ? "⚠️ " + dits.join(" ; ") : null;
}
/** Note d'un message parti chez personne. */
export function noteNonEnvoye(erreur) {
    return erreur.startsWith(PERSONNE_RELIEE) ? "⚠️ " + erreur + " : non envoyé" : "⚠️ non envoyé";
}

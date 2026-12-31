// Couche 5 : masque jetable (ui/src/masque-logique.ts). Textes, règles d'affichage de la modale, de
// la pastille et des bulles, lecture des erreurs de Rust. Les préfixes `MASQUE_…:`, les raisons 1 à 9
// et les noms de statut sont un contrat avec Rust (masque/mod.rs, masque/format.rs).

import { test } from "node:test";
import assert from "node:assert/strict";
import {
  TEXTES,
  dire,
  avecNom,
  libelleMasque,
  formaterReste,
  normaliserCode,
  codeComplet,
  texteErreurMasque,
  texteAbsent,
  texteEffacement,
  texteManquants,
  ecartHorodatage,
  doitMarquerNonMasque,
  compteCommeMasque,
  vueMasque,
  vuePastille,
  texteResteModale,
} from "../ui/js/masque-logique.js";

const NB = "\u00a0";
const STATUTS = ["aucun", "emission-seule", "reception-seule", "complet", "brule", "inutilisable", "inaccessible"];

test("p9_ui_avec_nom_jamais_relu", () => {
  assert.equal(avecNom("a {nom} b {nom}.", "$&"), "a $& b $&.");
  assert.equal(avecNom("a {nom} b {nom}.", "$1$`"), "a $1$` b $1$`.");
  assert.equal(avecNom("x {nom} y", "{raison}"), "x {raison} y");
  assert.equal(avecNom("x {nom} y", "{nom}"), "x {nom} y");
  assert.equal(avecNom("x {nom}.", ""), "x .");
  assert.equal(avecNom("sans marqueur", "Bob"), "sans marqueur");
});

test("p9_ui_dire_une_seule_passe", () => {
  // Une valeur insérée n'est jamais relue, ni par le gabarit ni par le nom.
  assert.equal(
    dire("etat-inutilisable", { raison: "{nom} $& $1 {raison}" }, "Bob"),
    "Masque inutilisable : {nom} $& $1 {raison}. Supprime-le puis refaites-en un ensemble.",
  );
  // Le {nom} du gabarit est remplacé.
  assert.equal(dire("etat-complet", {}, "Bob"), "Masque actif avec Bob.");
  // Un nom qui contient {raison} n'est jamais rempli.
  assert.equal(
    dire("etat-inutilisable", { raison: "abîmé" }, "{raison}"),
    "Masque inutilisable : abîmé. Supprime-le puis refaites-en un ensemble.",
  );
  assert.equal(dire("etat-aucun-suite", { raison: "X" }, "{raison}"), "Crée ta moitié, ou importe celle de {raison} s'il a commencé.");
  // Sans nom, {nom} reste ; une valeur absente laisse son marqueur ; seules les propriétés propres comptent.
  assert.equal(dire("etat-complet"), "Masque actif avec {nom}.");
  assert.equal(dire("echec-etat", {}), "État du masque impossible à lire : {e}");
  assert.equal(dire("echec-etat", Object.create({ e: "hérité" })), "État du masque impossible à lire : {e}");
  assert.equal(dire("echec-etat", { e: "$`$'" }), "État du masque impossible à lire : $`$'");
});

test("p9_ui_vues_des_sept_statuts", () => {
  // Le SENS de chaque statut, en toutes lettres : comparer à la table elle-même ne verrait pas un échange.
  const libelles = {
    aucun: "aucun avec cet ami",
    "emission-seule": "ta moitié est créée, il manque la sienne",
    "reception-seule": "sa moitié est importée, il manque la tienne",
    complet: "vos deux moitiés sont là",
    brule: "à supprimer et à refaire ensemble",
    inutilisable: "inutilisable",
    inaccessible: "momentanément illisible",
  };
  for (const s of STATUTS) assert.equal(libelleMasque(s), "Masque jetable : " + libelles[s], s);
  const vue = (phrases, o = {}) => ({ phrases, creer: false, importer: false, exiger: false, supprimer: false, ...o });
  const attendu = {
    "aucun|true": vue(["etat-aucun", "etat-aucun-suite"], { creer: true, importer: true }),
    "aucun|false": vue(["etat-aucun", "etat-non-appaire"]),
    "emission-seule|true": vue(["etat-emission"], { importer: true, supprimer: true }),
    "emission-seule|false": vue(["etat-emission", "etat-non-appaire"], { supprimer: true }),
    "reception-seule|true": vue(["etat-reception"], { creer: true, supprimer: true }),
    "reception-seule|false": vue(["etat-reception", "etat-non-appaire"], { supprimer: true }),
    "complet|true": vue(["etat-complet"], { exiger: true, supprimer: true }),
    "complet|false": vue(["etat-complet"], { exiger: true, supprimer: true }),
    "brule|true": vue(["etat-brule"], { supprimer: true }),
    "brule|false": vue(["etat-brule"], { supprimer: true }),
    "inutilisable|true": vue(["etat-inutilisable"], { supprimer: true }),
    "inutilisable|false": vue(["etat-inutilisable"], { supprimer: true }),
    "inaccessible|true": vue(["etat-inaccessible"]),
    "inaccessible|false": vue(["etat-inaccessible"]),
  };
  for (const s of STATUTS) {
    for (const a of [true, false]) {
      const v = vueMasque(s, a);
      assert.deepEqual(v, attendu[s + "|" + a], s + " appairé=" + a);
      for (const k of v.phrases) assert.ok(k in TEXTES, k);
      // Jamais de suppression pour un masque momentanément illisible ; jamais d'échange sans appairage.
      if (s === "inaccessible") assert.equal(v.supprimer, false);
      if (!a) assert.ok(!v.creer && !v.importer, s);
    }
  }
  // Pastille.
  for (const envoi of [null, "attente", "pret"]) {
    for (const s of [null, "aucun", "emission-seule", "reception-seule"]) assert.equal(vuePastille(s, envoi, 4096, 10), null);
    for (const s of ["brule", "inutilisable", "inaccessible"]) {
      assert.deepEqual(vuePastille(s, envoi, 4096, 10), {
        classe: "ko",
        texte: TEXTES["pastille-" + s],
        titre: TEXTES["libelle-" + s],
      });
    }
  }
  for (const envoi of [null, "attente"]) {
    assert.deepEqual(vuePastille("complet", envoi, 4096, 10), {
      classe: "attente",
      texte: TEXTES["pastille-attente"],
      titre: TEXTES["titre-attente"],
    });
  }
  assert.deepEqual(vuePastille("complet", "pret", 100, 0), { classe: "attente", texte: "🎭 épuisé", titre: TEXTES["titre-epuise"] });
  // Les états où Rust protège ou refuse le texte.
  assert.deepEqual(STATUTS.filter(compteCommeMasque), ["complet", "brule", "inutilisable", "inaccessible"]);
});

test("p9_ui_restes_arrondis_vers_le_bas", () => {
  assert.equal(formaterReste(491520, 1706), "480 Kio · environ 1" + NB + "700 messages");
  assert.equal(formaterReste(3932160, 13653), "3,7 Mio · environ 13" + NB + "600 messages");
  assert.equal(formaterReste(31457280, 109226), "30 Mio · environ 109" + NB + "000 messages");
  assert.equal(formaterReste(300, 1), "moins de 1 Kio · environ 1 message");
  assert.equal(formaterReste(0, 0), "épuisé");
  assert.equal(formaterReste(4096, -1), "épuisé");
  assert.equal(formaterReste(1023, 3), "moins de 1 Kio · environ 3 messages");
  assert.equal(formaterReste(1048575, 999), "1" + NB + "023 Kio · environ 999 messages");
  assert.equal(formaterReste(1048576, 1000), "1 Mio · environ 1" + NB + "000 messages");
  // 1153433 octets = 1,0999… Mio : arrondi vers le bas, sans « ,0 ».
  assert.equal(formaterReste(1153433, 1999), "1 Mio · environ 1" + NB + "990 messages");
  assert.equal(formaterReste(1153434, 2), "1,1 Mio · environ 2 messages");
});

test("la phrase « ce qui reste » de la modale", () => {
  assert.equal(
    texteResteModale(491520, 1706, 12345, 1),
    "Il te reste 480 Kio · environ 1" + NB + "700 messages. Zone d'état : environ 12" + NB + "345 ouvertures de session.",
  );
  assert.equal(texteResteModale(100, 0, 50, 3), TEXTES["titre-epuise"]);
  assert.equal(texteResteModale(100, 0, 50, 2), TEXTES["titre-epuise"] + " " + TEXTES.calculatoire);
  assert.equal(
    texteResteModale(2048, 3, 7, 4),
    "Il te reste 2 Kio · environ 3 messages. Zone d'état : environ 7 ouvertures de session. " + TEXTES.calculatoire,
  );
});

test("p9_ui_pastille_neuve_de_512_kio", () => {
  assert.deepEqual(vuePastille("complet", "pret", 491520, 1706), {
    classe: "",
    texte: "🎭 480 Kio · environ 1" + NB + "700 messages",
    titre: TEXTES["titre-pret"],
  });
});

test("p9_ui_code_normalise", () => {
  const code = "0123456789ABCDEFGHJKMNPQRSTV"; // 28 caractères de l'alphabet
  assert.equal(normaliserCode(code), "0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV");
  assert.equal(normaliserCode("abcd efgh-jkmn"), "ABCD-EFGH-JKMN");
  assert.equal(normaliserCode("oil"), "011");
  assert.equal(normaliserCode(code + "W"), "0123-4567-89AB-CDEF-GHJK-MNPQ-RSTV");
  assert.equal(normaliserCode(""), "");
  assert.equal(codeComplet(code), true);
  assert.equal(codeComplet(code.toLowerCase()), true);
  assert.equal(codeComplet("0123-4567 89ab-cdef ghjk-mnpq-rstv"), true);
  assert.equal(codeComplet("O123456789ABCDEFGHJKMNPQRSTV"), true, "O lu 0");
  assert.equal(codeComplet("0I23456789ABCDEFGHJKMNPQRSTV"), true, "I lu 1");
  assert.equal(codeComplet("0L23456789ABCDEFGHJKMNPQRSTV"), true, "L lu 1");
  assert.equal(codeComplet(code.slice(0, 27)), false, "27 caractères");
  assert.equal(codeComplet(code + "W"), false, "29 caractères");
  assert.equal(codeComplet("U" + code.slice(1)), false, "U refusé");
  assert.equal(codeComplet(""), false);
});

test("p9_ui_erreurs_par_prefixe", () => {
  const n = "Bob";
  assert.equal(texteErreurMasque("MASQUE_ATTENTE:", n), avecNom(TEXTES["envoi-attente"], n));
  assert.equal(texteErreurMasque("MASQUE_EPUISE:", n), avecNom(TEXTES["envoi-epuise"], n));
  assert.equal(texteErreurMasque("MASQUE_BRULE:", n), avecNom(TEXTES["envoi-brule"], n));
  const trop = (t) =>
    "🎭 Message non envoyé : il dépasse ce qui reste de ta moitié du masque avec Bob (" + t + "). Raccourcis-le, ou refaites un masque.";
  assert.equal(texteErreurMasque("MASQUE_TROP_LONG:12", n), trop("12 Kio"));
  assert.equal(texteErreurMasque("MASQUE_TROP_LONG:1500", n), trop("1" + NB + "500 Kio"));
  assert.equal(texteErreurMasque("MASQUE_TROP_LONG:0", n), trop("moins de 1 Kio"));
  assert.equal(texteErreurMasque("MASQUE_TROP_LONG:abc", n), trop("moins de 1 Kio"));
  assert.equal(texteErreurMasque("MASQUE_TROP_LONG:", n), trop("moins de 1 Kio"));
  assert.equal(
    texteErreurMasque("MASQUE_INUTILISABLE:état abîmé", n),
    "🎭 Message non envoyé : masque inutilisable (état abîmé). Ouvre 🎭 à côté du nom de Bob pour savoir quoi faire.",
  );
  assert.equal(
    texteErreurMasque("MASQUE_ECRITURE:disque plein", n),
    "🎭 Message NON envoyé : l'état du masque n'a pas pu être enregistré (disque plein). Libère de la place ou vérifie le disque, puis réessaie.",
  );
  const absent = texteErreurMasque("MASQUE_ABSENT_CHEZ_L_AMI:2", n);
  assert.equal(
    absent,
    "🎭 Message non envoyé : selon l'appli de Bob, vous n'avez pas le même masque. Cet avis n'est pas authentifié : un attaquant peut l'envoyer. Vérifiez en personne.",
  );
  assert.ok(absent.includes(TEXTES["raison-2"]));
  assert.ok(!absent.includes("Tes messages texte ne partent pas"), "la phrase de l'avis n'est pas imbriquée");
  assert.ok(texteErreurMasque("MASQUE_ABSENT_CHEZ_L_AMI:x", n).includes("(raison x)"));
  assert.ok(texteErreurMasque("MASQUE_ABSENT_CHEZ_L_AMI:6", n).includes("(raison 6)"));
  assert.equal(
    texteErreurMasque("MASQUE_COFFRE: ouvre ton coffre : c'est lui qui garde la clé de tes masques.", n),
    TEXTES["coffre-ferme"],
  );
  const inconnu = texteErreurMasque("MASQUE_NOUVEAU:détail", n);
  assert.ok(inconnu.startsWith("🎭 Message non envoyé : "), inconnu);
  assert.ok(inconnu.includes("NOUVEAU:détail"), inconnu);
  assert.ok(!inconnu.includes("MASQUE_"), inconnu);
  assert.equal(texteErreurMasque("la session vient de se terminer", n), "la session vient de se terminer");
  assert.equal(texteErreurMasque("ce masque vient d'un autre ami que {nom}", n), "ce masque vient d'un autre ami que Bob");
  assert.equal(texteErreurMasque("masque_attente: minuscules", n), "masque_attente: minuscules");
});

/** Tous les textes d'échec et d'alerte que l'interface compose, pour un nom donné. */
function textesComposes(nom) {
  const erreurs = [
    "MASQUE_ATTENTE:",
    "MASQUE_EPUISE:",
    "MASQUE_BRULE:",
    "MASQUE_TROP_LONG:3",
    "MASQUE_TROP_LONG:0",
    "MASQUE_INUTILISABLE:état abîmé",
    "MASQUE_ECRITURE:disque plein",
    "MASQUE_COFFRE: ouvre ton coffre : c'est lui qui garde la clé de tes masques.",
    "MASQUE_NOUVEAU:détail",
    "MASQUE_INCONNU:",
    "sans préfixe {nom}",
  ];
  for (let r = 0; r <= 10; r++) erreurs.push("MASQUE_ABSENT_CHEZ_L_AMI:" + r);
  const t = erreurs.map((e) => texteErreurMasque(e, nom));
  for (const r of [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 200]) t.push(texteAbsent(r, nom));
  for (const s of STATUTS) {
    for (const k of vueMasque(s, true).phrases.concat(vueMasque(s, false).phrases)) t.push(dire(k, { raison: "r", e: "e" }, nom));
  }
  t.push(formaterReste(491520, 1706), formaterReste(0, 0), texteManquants(1), texteManquants(5));
  return t;
}

test("p9_ui_aucun_texte_ne_pousse_au_repli", () => {
  const interdits = ["désactiver", "décoche", "coupe « exiger »", "sans masque"];
  for (const t of textesComposes("Bob")) {
    assert.ok(t.length > 0);
    for (const i of interdits) assert.ok(!t.toLowerCase().includes(i), "« " + i + " » dans : " + t);
    assert.ok(!t.includes("MASQUE_"), t);
    assert.ok(!t.includes("{"), "marqueur resté dans : " + t);
    assert.ok(!t.includes("\u{1F510}"), t);
  }
  for (const [k, v] of Object.entries(TEXTES)) {
    assert.equal(typeof v, "string", k);
    assert.ok(v.length > 0, k + " est vide");
    assert.ok(!v.includes("\u{1F510}"), k + " contient le symbole du coffre");
    assert.ok(!v.includes("MASQUE_"), k);
    for (const i of ["désactiver", "décoche", "coupe « exiger »"]) assert.ok(!v.toLowerCase().includes(i), k + " : « " + i + " »");
    // `titre-attente` dit « jamais envoyé sans masque » : un constat, pas une invitation.
    if (k !== "titre-attente") assert.ok(!v.toLowerCase().includes("sans masque"), k + " : « sans masque »");
  }
});

test("p9_ui_raisons_d_absence", () => {
  // Contrat avec Rust (masque/format.rs, R_SANS_MASQUE à R_RESTAURE) : le sens de chaque numéro, en toutes lettres.
  // Comparer à la table elle-même ne verrait pas deux raisons échangées.
  const sens = {
    1: "il n'a pas de masque avec toi",
    2: "vous n'avez pas le même masque",
    3: "il n'arrive pas à lire son masque",
    4: "la zone d'état de son masque est épuisée",
    5: "son masque est incomplet : il lui manque une des deux moitiés",
    7: "elle n'arrive pas à enregistrer l'état de son masque",
    9: "son profil a été restauré ou copié",
  };
  for (const [r, s] of Object.entries(sens)) {
    assert.ok(texteAbsent(Number(r), "Bob").startsWith("Selon l'appli de Bob, " + s), "raison " + r);
    assert.ok(texteErreurMasque("MASQUE_ABSENT_CHEZ_L_AMI:" + r, "Bob").includes("selon l'appli de Bob, " + s), "raison " + r);
  }
  for (const r of [1, 2, 3, 4, 5, 7, 9]) {
    assert.equal(
      texteAbsent(r, "Bob"),
      "Selon l'appli de Bob, " +
        TEXTES["raison-" + r] +
        ". Tes messages texte ne partent pas. (Avis non authentifié : un attaquant peut l'envoyer. Vérifiez en personne.)",
      "raison " + r,
    );
  }
  for (const r of [0, 6, 8, 200]) {
    const t = texteAbsent(r, "Bob");
    assert.ok(t.includes("il ne peut pas recevoir tes messages sous masque (raison " + r + ")"), t);
    assert.ok(t.startsWith("Selon l'appli de Bob, "), t);
  }
});

test("p9_ui_effacement_du_fichier_source", () => {
  // Contrat avec Rust (`masque_importer`, champ `effacement`). Le doute dit « pas effacé ».
  assert.equal(texteEffacement("fait"), "Fichier écrasé puis supprimé de la clé (au mieux : la clé peut en garder une copie interne).");
  assert.equal(texteEffacement("non-demande"), "Fichier laissé sur la clé (tu l'as demandé).");
  const rate = (r) => "Le fichier n'a pas pu être effacé de la clé (" + r + ") : efface-le toi-même.";
  assert.equal(texteEffacement("impossible:accès refusé"), rate("accès refusé"));
  assert.equal(texteEffacement("impossible:a:b $&"), rate("a:b $&"), "le reste de la valeur, tel quel");
  assert.equal(texteEffacement("Fait"), rate("Fait"));
  assert.equal(texteEffacement("fait "), rate("fait "));
  assert.equal(texteEffacement("nouveau"), rate("nouveau"));
  assert.equal(texteEffacement(""), rate(""));
});

test("p9_ui_ecart_d_horodatage", () => {
  const T = 1_700_000_000_000;
  const MIN = 60_000;
  assert.equal(ecartHorodatage(T - 10 * MIN, T), null);
  assert.equal(ecartHorodatage(T, T), null);
  assert.equal(ecartHorodatage(T - 10 * MIN - 1, T), "envoyé il y a 10 minutes");
  assert.equal(ecartHorodatage(T - 59 * MIN, T), "envoyé il y a 59 minutes");
  assert.equal(ecartHorodatage(T - 60 * MIN, T), "envoyé il y a 1 heure");
  assert.equal(ecartHorodatage(T - 23 * 60 * MIN, T), "envoyé il y a 23 heures");
  assert.equal(ecartHorodatage(T - 24 * 60 * MIN, T), "envoyé il y a 1 jour");
  assert.equal(ecartHorodatage(T - 3 * 24 * 60 * MIN, T), "envoyé il y a 3 jours");
  assert.equal(ecartHorodatage(T + 9 * MIN, T), null);
  assert.equal(ecartHorodatage(T + 11 * MIN, T), TEXTES["ecart-futur"]);
});

test("p9_ui_marque_non_masque", () => {
  const attendu = {
    masque: [false, false, false, false],
    "tunnel-seul": [true, true, true, true],
    tunnel: [false, true, true, true],
    sans: [false, true, true, true],
  };
  for (const [p, vals] of Object.entries(attendu)) {
    const combis = [
      [false, false],
      [false, true],
      [true, false],
      [true, true],
    ];
    combis.forEach(([aDes, verrou], i) => {
      assert.equal(doitMarquerNonMasque(p, aDes, verrou), vals[i], p + " aDesMasques=" + aDes + " coffreVerrouille=" + verrou);
    });
  }
});

test("p9_ui_manquants_singulier_pluriel", () => {
  assert.equal(texteManquants(1), TEXTES["manquants-un"]);
  assert.equal(texteManquants(2), "⚠️ 2 messages manquants avant celui-ci (perdus, supprimés en route, ou jamais partis)");
  assert.equal(texteManquants(1200), "⚠️ 1" + NB + "200 messages manquants avant celui-ci (perdus, supprimés en route, ou jamais partis)");
});

# ruff: noqa: E501 - long sentences of help text read better unbroken
"""Detailed help of each command, shown by `veltrix help COMMAND` and by `help COMMAND` in the console.

`--help` lists the options; this guide explains, in plain words, what a command is for, with
examples to copy and the points to know. Each text is written in English and in French here,
next to each other, because these are long texts that are easier to keep in step side by side
than through the translation table. A test checks that every command has an entry, and that
every example only uses commands and options that exist.
"""

from dataclasses import dataclass, field

from veltrix_cli import i18n


@dataclass(frozen=True)
class Text:
    en: str
    fr: str

    def __str__(self) -> str:
        return self.fr if i18n.language() == "fr" else self.en


@dataclass(frozen=True)
class Example:
    command: str
    explanation: Text


@dataclass(frozen=True)
class Guide:
    about: Text
    examples: tuple[Example, ...] = ()
    tips: tuple[Text, ...] = field(default_factory=tuple)


def _g(
    en: str, fr: str, examples: tuple[tuple[str, str, str], ...] = (), tips: tuple[tuple[str, str], ...] = ()
) -> Guide:
    return Guide(
        Text(en, fr),
        tuple(Example(command, Text(e, f)) for command, e, f in examples),
        tuple(Text(e, f) for e, f in tips),
    )


SCOPE_TIP = (
    "Every collection stays inside the authorized scope of the investigation: a target outside it is refused.",
    "Toute collecte reste dans le périmètre autorisé de l'investigation : une cible hors périmètre est refusée.",
)
REF_TIP = (
    "Without a reference, the command uses the investigation selected with `use INV-0001` in the console.",
    "Sans référence, la commande utilise l'investigation choisie avec `use INV-0001` dans la console.",
)
CSV_TIP = (
    "Add --json for scripts, or --csv to open the result in a spreadsheet.",
    "Ajoutez --json pour un script, ou --csv pour ouvrir le résultat dans un tableur.",
)

GUIDES: dict[str, Guide] = {
    # ---------------------------------------------------------------- general
    "help": _g(
        "Explains a command in plain words, with examples. Give the command as you would type it.",
        "Explique une commande avec des mots simples et des exemples. Donnez la commande comme vous la taperiez.",
        (
            ("veltrix help collect", "How to collect, with examples.", "Comment collecter, avec des exemples."),
            ("veltrix help evidence seal", "Help of a sub-command.", "L'aide d'une sous-commande."),
            ("veltrix help", "Every command, in one list.", "Toutes les commandes, en une liste."),
        ),
        (
            (
                "`--help` after any command lists its options only.",
                "`--help` après une commande liste seulement ses options.",
            ),
        ),
    ),
    "version": _g(
        "Shows the version of VELTRIX, of Python and of the system. Useful when you report a problem.",
        "Affiche la version de VELTRIX, de Python et du système. Utile quand vous signalez un problème.",
        (("veltrix version", "Show the versions.", "Afficher les versions."),),
    ),
    "doctor": _g(
        "Checks that everything is ready: Python, the configuration and its permissions, the data folder, the "
        "database and the plugins. Run it after installing, or when something does not work.",
        "Vérifie que tout est prêt : Python, la configuration et ses permissions, le dossier de données, la base "
        "et les plugins. Lancez-la après l'installation, ou quand quelque chose ne marche pas.",
        (
            ("veltrix doctor", "Check the installation, offline.", "Vérifier l'installation, sans réseau."),
            ("veltrix doctor --network", "Also check that DNS answers.", "Vérifier aussi que le DNS répond."),
        ),
        (
            (
                "It exits with code 7 when a check fails, so a script can stop.",
                "Elle sort avec le code 7 si une vérification échoue, pour qu'un script puisse s'arrêter.",
            ),
        ),
    ),
    "banner": _g(
        "Shows the start-up banner again, with the number of plugins and of active investigations.",
        "Réaffiche la bannière de démarrage, avec le nombre de plugins et d'investigations actives.",
        (("veltrix banner", "Show the banner.", "Afficher la bannière."),),
    ),
    "console": _g(
        "Opens the interactive console: you type commands without `veltrix` in front, and `use INV-0001` "
        "keeps one investigation selected. Running `veltrix` alone in a terminal does the same.",
        "Ouvre la console interactive : vous tapez les commandes sans `veltrix` devant, et `use INV-0001` garde "
        "une investigation sélectionnée. Lancer `veltrix` seul dans un terminal fait la même chose.",
        (("veltrix console", "Open the console.", "Ouvrir la console."),),
        (
            (
                "In the console: help, help COMMAND, use, back, banner, clear, exit.",
                "Dans la console : help, help COMMANDE, use, back, banner, clear, exit.",
            ),
        ),
    ),
    "collect": _g(
        "Collects information on the targets of an investigation, with the installed plugins. By default it "
        "runs every enabled plugin on every target of the scope. Each answer of a source is kept as evidence "
        "and sealed at the end.",
        "Collecte des informations sur les cibles d'une investigation, avec les plugins installés. Par défaut, "
        "elle lance chaque plugin activé sur chaque cible du périmètre. Chaque réponse d'une source est gardée "
        "comme preuve, puis scellée à la fin.",
        (
            ("veltrix collect INV-0001", "Everything, on every target.", "Tout, sur toutes les cibles."),
            ("veltrix collect 1 -t www.example.org", "Only one target of the scope.", "Une seule cible du périmètre."),
            (
                "veltrix collect 1 -m domain -m email",
                "Only the domain and email modules.",
                "Seulement les modules domaine et e-mail.",
            ),
            ("veltrix collect 1 -p dns-records", "Only one plugin.", "Un seul plugin."),
            (
                "veltrix collect 1 --preset discreet",
                "No lookup service receives the targets.",
                "Aucun service de recherche ne reçoit les cibles.",
            ),
            ("veltrix -v collect 1", "Show each run as it ends.", "Afficher chaque exécution à mesure."),
            (
                "veltrix collect 1 -j 8",
                "Eight runs at the same time (4 by default, 1 for one after the other).",
                "Huit exécutions en même temps (4 par défaut, 1 pour l'une après l'autre).",
            ),
            (
                "veltrix collect 1 --skip-recent 2h",
                "Resume after an interruption: skip what succeeded in the last 2 hours.",
                "Reprendre après une interruption : sauter ce qui a réussi ces 2 dernières heures.",
            ),
        ),
        (
            SCOPE_TIP,
            (
                "Plugins that contact the target itself run only if the scope was created with --allow-direct.",
                "Les plugins qui contactent la cible elle-même ne tournent que si le périmètre a été créé avec --allow-direct.",
            ),
            (
                "A plugin that needs a missing API key is skipped, and the command says which.",
                "Un plugin dont la clé d'API manque est sauté, et la commande dit lequel.",
            ),
            (
                "Ctrl+C stops the collection: the finished runs are kept and sealed. A failing source is retried "
                "twice (network.retries), and each plugin has a time budget.",
                "Ctrl+C arrête la collecte : les exécutions terminées sont gardées et scellées. Une source en panne "
                "est réessayée deux fois (network.retries), et chaque plugin a un budget de temps.",
            ),
            (
                "The exit code is 8 if at least one run failed; the others are kept.",
                "Le code de sortie vaut 8 si au moins une exécution a échoué ; les autres sont gardées.",
            ),
        ),
    ),
    "report": _g(
        "Writes a report of an investigation from what is stored: scope, runs, facts, entities, relations, "
        "notes, hypotheses and evidence. It invents nothing and keeps inferred relations apart.",
        "Écrit le rapport d'une investigation à partir de ce qui est stocké : périmètre, exécutions, faits, "
        "entités, relations, notes, hypothèses et preuves. Il n'invente rien et tient les relations inférées à part.",
        (
            (
                "veltrix report 1 -f rapport.html",
                "An HTML report, to open in a browser.",
                "Un rapport HTML, à ouvrir dans un navigateur.",
            ),
            ("veltrix report 1 -F md -f rapport.md", "A Markdown report.", "Un rapport Markdown."),
            ("veltrix report 1 -F json", "JSON on the screen, for a script.", "Du JSON à l'écran, pour un script."),
            (
                "veltrix report 1 -F stix --tlp green -f lot.json",
                "A STIX 2.1 bundle to share, marked TLP:GREEN.",
                "Un lot STIX 2.1 à partager, marqué TLP:GREEN.",
            ),
        ),
        (
            (
                "An existing file is never replaced unless you add --force.",
                "Un fichier existant n'est jamais remplacé sans --force.",
            ),
            (
                "The STIX export holds observed facts only: no inferred relation, note or hypothesis.",
                "L'export STIX ne contient que des faits observés : ni relation inférée, ni note, ni hypothèse.",
            ),
            ("For a PDF, open the HTML report and print it.", "Pour un PDF, ouvrez le rapport HTML et imprimez-le."),
        ),
    ),
    # ---------------------------------------------------------------- investigations
    "investigation": _g(
        "An investigation is the frame of your work: a name, a reason (the authorization), an owner, the targets "
        "you may look at, and an end date. Every collection happens inside one.",
        "Une investigation est le cadre de votre travail : un nom, une raison (l'autorisation), un responsable, les "
        "cibles que vous pouvez examiner et une date de fin. Toute collecte se fait dans l'une d'elles.",
        (
            (
                'veltrix investigation create -n "Audit" -p "Mission ENG-1" -t example.org',
                "Create one.",
                "En créer une.",
            ),
            ("veltrix investigation list", "See them all.", "Les voir toutes."),
        ),
    ),
    "investigation create": _g(
        "Creates an investigation and its scope. Give a short name, the reason you are authorized (a mandate, a "
        "ticket), and each target. The type of a target is detected: domain, IP, range, URL, email or username.",
        "Crée une investigation et son périmètre. Donnez un nom court, la raison pour laquelle vous êtes autorisé "
        "(un mandat, un ticket) et chaque cible. Le type d'une cible est détecté : domaine, IP, plage, URL, e-mail ou pseudonyme.",
        (
            (
                'veltrix investigation create -n "Audit example" -p "Mission ENG-2026-014" -t example.org -t 203.0.113.0/24',
                "A domain and an address range, for 30 days.",
                "Un domaine et une plage d'adresses, pour 30 jours.",
            ),
            (
                'veltrix investigation create -n "Web" -p "Ticket SEC-42" -t example.org -e 7d --allow-direct',
                "For 7 days, with direct contact allowed (one page and one TLS handshake per target).",
                "Pour 7 jours, avec le contact direct autorisé (une page et une poignée de main TLS par cible).",
            ),
            (
                'veltrix investigation create -n "Pseudo" -p "Mandat 2026-07" -t username:alice -t \'*.example.net\'',
                "A username, and every subdomain of example.net.",
                "Un pseudonyme, et tous les sous-domaines d'example.net.",
            ),
        ),
        (
            (
                "Without options in a terminal, the command asks for each value.",
                "Sans option dans un terminal, la commande demande chaque valeur.",
            ),
            (
                "A wildcard (*.example.net) or a range authorizes names and addresses, but nothing is enumerated.",
                "Un joker (*.example.net) ou une plage autorise des noms et des adresses, mais rien n'est énuméré.",
            ),
            ("The authorization lasts one year at most.", "L'autorisation dure un an au plus."),
        ),
    ),
    "investigation list": _g(
        "Lists your investigations, with their state (active, closed, expired), owner and end date.",
        "Liste vos investigations, avec leur état (active, clôturée, expirée), leur responsable et leur date de fin.",
        (
            ("veltrix investigation list", "All of them.", "Toutes."),
            (
                "veltrix investigation list -s active",
                "Only those you can still collect on.",
                "Seulement celles où l'on peut encore collecter.",
            ),
            (
                "veltrix investigation list --owner alice -q audit",
                "Those of alice whose name contains audit.",
                "Celles d'alice dont le nom contient audit.",
            ),
            ("veltrix --csv investigation list", "As CSV, for a spreadsheet.", "En CSV, pour un tableur."),
        ),
    ),
    "investigation show": _g(
        "Shows one investigation: its reason, owner, dates, methods, every target of its scope and the history "
        "of that scope.",
        "Affiche une investigation : sa raison, son responsable, ses dates, ses méthodes, chaque cible de son "
        "périmètre et l'historique de ce périmètre.",
        (("veltrix investigation show 1", "Show INV-0001.", "Afficher INV-0001."),),
        (REF_TIP,),
    ),
    "investigation extend": _g(
        "Moves the end of the authorization later, when the client extends the mission. The new end is counted "
        "from now and must come after the current one. An expired investigation becomes active again.",
        "Repousse la fin de l'autorisation, quand le client prolonge la mission. La nouvelle fin se compte à partir "
        "de maintenant et doit venir après l'actuelle. Une investigation expirée redevient active.",
        (
            (
                'veltrix investigation extend 1 -e 30d -r "Mission prolongée, avenant 2"',
                "30 more days from now, with the reason.",
                "30 jours de plus à partir de maintenant, avec le motif.",
            ),
            (
                'veltrix investigation extend 1 -e 2027-03-31 -r "Ticket SEC-42 renouvelé"',
                "Until the end of 31 March 2027 (UTC).",
                "Jusqu'à la fin du 31 mars 2027 (UTC).",
            ),
        ),
        (
            (
                "Each step lasts one year at most from the day you extend.",
                "Chaque prolongation dure un an au plus à partir du jour où vous la faites.",
            ),
            (
                "To stop earlier, close the investigation: an end date is never moved earlier.",
                "Pour arrêter plus tôt, clôturez l'investigation : une date de fin n'est jamais avancée.",
            ),
            REF_TIP,
        ),
    ),
    "investigation scope": _g(
        "Changes the scope of an investigation while the work goes on: add or remove targets, allow or withdraw "
        "direct contact. Each change needs a reason (an amendment, a ticket, an email from the client) and stays in "
        "the history, which reports show.",
        "Fait évoluer le périmètre d'une investigation pendant le travail : ajouter ou retirer des cibles, autoriser "
        "ou retirer le contact direct. Chaque changement demande un motif (un avenant, un ticket, un e-mail du client) "
        "et reste dans l'historique, que les rapports reprennent.",
        (
            (
                'veltrix investigation scope add 1 -t www.example.org -r "Avenant 1 du mandat"',
                "Add a target.",
                "Ajouter une cible.",
            ),
            ("veltrix investigation scope history 1", "See every change.", "Voir chaque changement."),
        ),
        (
            (
                "A closed investigation never changes; an expired one must be extended first.",
                "Une investigation clôturée ne change plus ; une investigation expirée doit d'abord être prolongée.",
            ),
        ),
    ),
    "investigation scope add": _g(
        "Adds targets to the scope. The type of each target is detected, as with `create`. A target already in the "
        "scope is left as it is.",
        "Ajoute des cibles au périmètre. Le type de chaque cible est détecté, comme avec `create`. Une cible déjà "
        "présente reste telle quelle.",
        (
            (
                'veltrix investigation scope add 1 -t www.example.org -r "Avenant 1 du mandat ENG-1"',
                "One more domain.",
                "Un domaine de plus.",
            ),
            (
                'veltrix investigation scope add 1 -t 198.51.100.0/24 -t username:alice -r "E-mail du client du 22/12"',
                "An address range and a username, with the reason.",
                "Une plage d'adresses et un pseudonyme, avec le motif.",
            ),
        ),
        (
            (
                "The reason is kept with the change, not in the audit trail, which keeps only counts and kinds.",
                "Le motif est gardé avec le changement, pas dans le journal d'audit, qui ne garde que les nombres et "
                "les types.",
            ),
            ("A scope holds 200 targets at most.", "Un périmètre compte 200 cibles au plus."),
        ),
    ),
    "investigation scope remove": _g(
        "Takes targets out of the scope: no new collection can touch them. What was already collected stays, and "
        "shows as out of scope in the entities and reports.",
        "Retire des cibles du périmètre : aucune nouvelle collecte ne peut les toucher. Ce qui a déjà été collecté "
        "reste, et apparaît hors périmètre dans les entités et les rapports.",
        (
            (
                'veltrix investigation scope remove 1 -t 203.0.113.0/24 -r "Plage retirée par le client"',
                "Remove an address range.",
                "Retirer une plage d'adresses.",
            ),
        ),
        (
            (
                "Give each target as it appears in `investigation show`. One target at least must remain.",
                "Donnez chaque cible telle qu'elle apparaît dans `investigation show`. Il doit en rester au moins une.",
            ),
        ),
    ),
    "investigation scope allow-direct": _g(
        "Authorizes direct contact for an existing investigation: one ordinary HTTPS request and one TLS handshake "
        "per in-scope target, as a visitor would. Never scanning or exploitation.",
        "Autorise le contact direct pour une investigation existante : une requête HTTPS ordinaire et une poignée de "
        "main TLS par cible du périmètre, comme un visiteur. Jamais de scan ni d'exploitation.",
        (
            (
                'veltrix investigation scope allow-direct 1 -r "Accord écrit du client, ticket SEC-7"',
                "Allow it, with the written agreement as reason.",
                "L'autoriser, avec l'accord écrit comme motif.",
            ),
        ),
    ),
    "investigation scope passive-only": _g(
        "Withdraws direct contact: from now on, only passive collection is authorized.",
        "Retire le contact direct : désormais, seule la collecte passive est autorisée.",
        (
            (
                'veltrix investigation scope passive-only 1 -r "Fin de la fenêtre de test"',
                "Back to passive only.",
                "Retour au passif seulement.",
            ),
        ),
    ),
    "investigation scope history": _g(
        "Lists every change of the scope, oldest first: creation, targets added or removed, expiry extended, direct "
        "contact allowed or withdrawn, with the date, author and reason.",
        "Liste chaque changement du périmètre, du plus ancien au plus récent : création, cibles ajoutées ou retirées, "
        "expiration repoussée, contact direct autorisé ou retiré, avec la date, l'auteur et le motif.",
        (
            ("veltrix investigation scope history 1", "The history of INV-0001.", "L'historique d'INV-0001."),
            (
                "veltrix --json investigation scope history 1",
                "As JSON, for a script.",
                "En JSON, pour un script.",
            ),
        ),
        (
            (
                "The history is never rewritten: a target added then removed shows both changes.",
                "L'historique n'est jamais réécrit : une cible ajoutée puis retirée montre les deux changements.",
            ),
            REF_TIP,
        ),
    ),
    "investigation close": _g(
        "Closes an investigation when the work is over: no collection is possible any more, but everything stays "
        "readable and reports can still be written.",
        "Clôture une investigation quand le travail est fini : plus aucune collecte n'est possible, mais tout reste "
        "lisible et les rapports peuvent encore être écrits.",
        (("veltrix investigation close 1", "Close INV-0001.", "Clôturer INV-0001."),),
    ),
    "investigation delete": _g(
        "Deletes an investigation with its scope, observations and evidence. The audit trail keeps a trace of the "
        "deletion. It cannot be undone.",
        "Supprime une investigation avec son périmètre, ses observations et ses preuves. Le journal d'audit garde une "
        "trace de la suppression. C'est définitif.",
        (
            ("veltrix investigation delete 1", "Asks for confirmation.", "Demande confirmation."),
            (
                "veltrix investigation delete 1 --yes",
                "Without question, for a script.",
                "Sans question, pour un script.",
            ),
        ),
        (
            (
                "Prefer `close` if you may need the data again.",
                "Préférez `close` si vous pourriez avoir besoin des données.",
            ),
        ),
    ),
    # ---------------------------------------------------------------- results
    "observations": _g(
        "Observations are the facts found by the collection: each one has a source, a date, a confidence and "
        "the evidence it comes from.",
        "Les observations sont les faits trouvés par la collecte : chacune a une source, une date, une confiance et "
        "la preuve dont elle vient.",
        (("veltrix observations list 1", "See the facts.", "Voir les faits."),),
    ),
    "observations list": _g(
        "Lists the facts found on the targets. Filters can be combined: they all apply together.",
        "Liste les faits trouvés sur les cibles. Les filtres se combinent : ils s'appliquent tous ensemble.",
        (
            ("veltrix observations list 1", "Every fact, sorted by entity.", "Tous les faits, triés par entité."),
            ("veltrix observations list 1 --type dns.", "Only DNS records.", "Seulement les enregistrements DNS."),
            (
                "veltrix observations list 1 -t example.org --sort recent",
                "One entity, the most recent first.",
                "Une entité, les plus récents d'abord.",
            ),
            (
                "veltrix observations list 1 --min-confidence 0.6 --since 7d",
                "Fairly sure facts of the last 7 days.",
                "Les faits assez sûrs des 7 derniers jours.",
            ),
            (
                "veltrix observations list 1 -q mail -p dns-records",
                "Values containing mail, found by one plugin.",
                "Les valeurs contenant mail, trouvées par un plugin.",
            ),
            ("veltrix --csv observations list 1 > faits.csv", "Everything in a CSV file.", "Tout dans un fichier CSV."),
        ),
        (
            (
                "A confidence says how direct the source is, not a probability.",
                "Une confiance dit à quel point la source est directe, ce n'est pas une probabilité.",
            ),
            (
                "At most 500 rows by default: raise it with --limit.",
                "500 lignes au plus par défaut : augmentez avec --limit.",
            ),
            CSV_TIP,
        ),
    ),
    "runs": _g(
        "A run is one plugin on one target. The history shows what ran, when, and what failed.",
        "Une exécution, c'est un plugin sur une cible. L'historique montre ce qui a tourné, quand, et ce qui a échoué.",
        (("veltrix runs list 1", "See the history.", "Voir l'historique."),),
    ),
    "runs list": _g(
        "Lists the collection runs, the newest first, with their state and the error of those that failed.",
        "Liste les exécutions de collecte, les plus récentes d'abord, avec leur état et l'erreur de celles qui ont échoué.",
        (
            ("veltrix runs list 1", "The last 100 runs.", "Les 100 dernières exécutions."),
            (
                "veltrix runs list 1 -s failed",
                "Only the failures, to see why.",
                "Seulement les échecs, pour voir pourquoi.",
            ),
            (
                "veltrix runs list 1 -p ct-subdomains --since 2d",
                "One plugin, in the last 2 days.",
                "Un plugin, sur les 2 derniers jours.",
            ),
        ),
    ),
    "entities": _g(
        "Entities are the things the facts talk about: the targets, and what they point to (addresses, mail "
        "servers, registrars, accounts…).",
        "Les entités sont ce dont parlent les faits : les cibles, et ce vers quoi elles pointent (adresses, serveurs "
        "de messagerie, registraires, comptes…).",
        (("veltrix entities list 1", "See the entities.", "Voir les entités."),),
    ),
    "entities list": _g(
        "Lists the entities of an investigation, and says for each one if it is a target and if it is inside the scope.",
        "Liste les entités d'une investigation, et dit pour chacune si c'est une cible et si elle est dans le périmètre.",
        (
            ("veltrix entities list 1", "All of them.", "Toutes."),
            ("veltrix entities list 1 --type ip", "Only IP addresses.", "Seulement les adresses IP."),
            (
                "veltrix entities list 1 --origin observed --scope out",
                "What was found outside the scope.",
                "Ce qui a été trouvé hors du périmètre.",
            ),
            ("veltrix entities list 1 -q example", "Values containing example.", "Les valeurs contenant example."),
        ),
        (
            (
                "An entity outside the scope cannot be collected on until you add it to a scope.",
                "Une entité hors périmètre ne peut pas être collectée tant que vous ne l'ajoutez pas à un périmètre.",
            ),
        ),
    ),
    "relations": _g(
        "Relations link two entities. Observed ones come straight from a fact (a domain resolves to an address). "
        "Inferred ones are calculated (two domains share an address): they are leads to check, not facts.",
        "Les relations relient deux entités. Les observées viennent directement d'un fait (un domaine pointe vers une "
        "adresse). Les inférées sont calculées (deux domaines partagent une adresse) : ce sont des pistes à vérifier, pas des faits.",
        (("veltrix relations list 1", "See the relations.", "Voir les relations."),),
    ),
    "relations list": _g(
        "Lists the relations, each with the facts it rests on. It can also draw the graph for Graphviz.",
        "Liste les relations, chacune avec les faits sur lesquels elle repose. Elle peut aussi dessiner le graphe pour Graphviz.",
        (
            ("veltrix relations list 1", "Every relation.", "Toutes les relations."),
            (
                "veltrix relations list 1 --kind inferred",
                "Only the leads to verify.",
                "Seulement les pistes à vérifier.",
            ),
            (
                "veltrix relations list 1 -e example.org",
                "Every relation of one entity.",
                "Toutes les relations d'une entité.",
            ),
            ("veltrix relations list 1 -r resolves_to", "Only one kind of relation.", "Un seul genre de relation."),
            (
                "veltrix relations list 1 --dot > graphe.dot",
                "A graph file; then: dot -Tsvg graphe.dot > graphe.svg",
                "Un fichier de graphe ; ensuite : dot -Tsvg graphe.dot > graphe.svg",
            ),
        ),
        (("Never present an inferred relation as a fact.", "Ne présentez jamais une relation inférée comme un fait."),),
    ),
    # ---------------------------------------------------------------- evidence
    "evidence": _g(
        "Evidence is every raw answer received from a source, kept with its SHA-256 fingerprint. Seals sign the "
        "list of fingerprints, so any later change can be detected.",
        "Les preuves sont toutes les réponses brutes reçues des sources, gardées avec leur empreinte SHA-256. Les "
        "scellés signent la liste des empreintes : toute modification ultérieure se voit.",
        (
            ("veltrix evidence list 1", "See the evidence.", "Voir les preuves."),
            ("veltrix evidence verify 1", "Check that nothing changed.", "Vérifier que rien n'a changé."),
        ),
    ),
    "evidence list": _g(
        "Lists the evidence of an investigation: where each answer comes from, its size and its fingerprint.",
        "Liste les preuves d'une investigation : d'où vient chaque réponse, sa taille et son empreinte.",
        (
            ("veltrix evidence list 1", "All of it.", "Toutes."),
            (
                "veltrix evidence list 1 -k dns -t example.org",
                "The DNS answers about one target.",
                "Les réponses DNS sur une cible.",
            ),
            (
                "veltrix evidence list 1 -p rdap-domain --since 1d",
                "One plugin, the last day.",
                "Un plugin, sur le dernier jour.",
            ),
        ),
        (
            (
                "A row marked redacted had personal data removed before it was stored.",
                "Une ligne marquée réduite a eu ses données personnelles retirées avant d'être stockée.",
            ),
        ),
    ),
    "evidence show": _g(
        "Shows the details of one piece of evidence, without its content.",
        "Affiche le détail d'une preuve, sans son contenu.",
        (("veltrix evidence show EV-000001", "Show the first piece of evidence.", "Afficher la première preuve."),),
    ),
    "evidence export": _g(
        "Writes the content of one piece of evidence to a file, after checking its fingerprint.",
        "Écrit le contenu d'une preuve dans un fichier, après avoir vérifié son empreinte.",
        (("veltrix evidence export 1 -f reponse.json", "Save the first answer.", "Enregistrer la première réponse."),),
        (
            (
                "The content came from outside: open it with care.",
                "Le contenu vient de l'extérieur : ouvrez-le avec prudence.",
            ),
        ),
    ),
    "evidence verify": _g(
        "Computes again the fingerprint of every stored answer, and checks the seals and their timestamps.",
        "Recalcule l'empreinte de chaque réponse stockée, et vérifie les scellés et leurs horodatages.",
        (("veltrix evidence verify 1", "Check INV-0001.", "Vérifier INV-0001."),),
        (
            (
                "Exit code 7 if anything does not match: that piece of evidence was changed or damaged.",
                "Code de sortie 7 si quelque chose ne correspond pas : la preuve a été modifiée ou abîmée.",
            ),
        ),
    ),
    "evidence seal": _g(
        "Seals the evidence now: a list of every fingerprint, signed with your local key and linked to the "
        "previous seal. `collect` already does it after each collection.",
        "Scelle les preuves maintenant : une liste de toutes les empreintes, signée avec votre clé locale et reliée au "
        "scellé précédent. `collect` le fait déjà après chaque collecte.",
        (("veltrix evidence seal 1", "Seal INV-0001 now.", "Sceller INV-0001 maintenant."),),
    ),
    "evidence seals": _g(
        "Lists the seals of an investigation, oldest first.",
        "Liste les scellés d'une investigation, du plus ancien au plus récent.",
        (("veltrix evidence seals 1", "See the seals.", "Voir les scellés."),),
    ),
    "evidence seal-export": _g(
        "Writes a seal to a JSON file that someone else can check without VELTRIX's database.",
        "Écrit un scellé dans un fichier JSON que quelqu'un d'autre peut vérifier sans la base de VELTRIX.",
        (
            (
                "veltrix evidence seal-export S-0001 -f scelle.json",
                "Export the first seal.",
                "Exporter le premier scellé.",
            ),
        ),
        (
            (
                "Publish your key fingerprint too (`evidence key`), so the reader can trust the signature.",
                "Publiez aussi l'empreinte de votre clé (`evidence key`), pour que le lecteur puisse se fier à la signature.",
            ),
        ),
    ),
    "evidence seal-check": _g(
        "Checks an exported seal file on its own: the fingerprint of its list and its signature.",
        "Vérifie seul un fichier de scellé exporté : l'empreinte de sa liste et sa signature.",
        (("veltrix evidence seal-check scelle.json", "Check a received seal.", "Vérifier un scellé reçu."),),
        (
            (
                "Compare the key fingerprint shown with the one the analyst published.",
                "Comparez l'empreinte de clé affichée avec celle que l'analyste a publiée.",
            ),
        ),
    ),
    "evidence key": _g(
        "Shows the public key that signs your seals, and its fingerprint, to publish with exported seals.",
        "Affiche la clé publique qui signe vos scellés, et son empreinte, à publier avec les scellés exportés.",
        (("veltrix evidence key", "Show the key.", "Afficher la clé."),),
    ),
    "evidence timestamp": _g(
        "Has a seal timestamped by an RFC 3161 authority, which certifies the seal existed at its time. Only the "
        "fingerprint of the seal is sent, never the evidence.",
        "Fait horodater un scellé par une autorité RFC 3161, qui certifie que le scellé existait à son heure. Seule "
        "l'empreinte du scellé est envoyée, jamais les preuves.",
        (
            (
                "veltrix evidence timestamp S-0001 --tsa https://freetsa.org/tsr",
                "Timestamp at FreeTSA.",
                "Horodater chez FreeTSA.",
            ),
            (
                "veltrix config set tsa_url https://freetsa.org/tsr",
                "Then each collection is timestamped on its own.",
                "Ensuite chaque collecte est horodatée toute seule.",
            ),
        ),
        (
            (
                "Trust the authority's root first with `evidence tsa trust`, or the timestamp stays untrusted.",
                "Faites d'abord confiance à la racine de l'autorité avec `evidence tsa trust`, sinon l'horodatage reste non fiable.",
            ),
        ),
    ),
    "evidence timestamps": _g(
        "Lists the timestamps of the seals of an investigation, with their state.",
        "Liste les horodatages des scellés d'une investigation, avec leur état.",
        (("veltrix evidence timestamps 1", "See the timestamps.", "Voir les horodatages."),),
    ),
    "evidence tsa": _g(
        "Keeps the root certificates of the timestamp authorities you trust.",
        "Garde les certificats racines des autorités d'horodatage auxquelles vous faites confiance.",
        (("veltrix evidence tsa list", "See the trusted roots.", "Voir les racines de confiance."),),
    ),
    "evidence tsa trust": _g(
        "Trusts the root certificate of a timestamp authority. Check its fingerprint against the one the authority "
        "publishes before you trust it.",
        "Fait confiance au certificat racine d'une autorité d'horodatage. Comparez son empreinte avec celle que publie "
        "l'autorité avant de lui faire confiance.",
        (("veltrix evidence tsa trust cacert.pem", "Trust a root.", "Faire confiance à une racine."),),
    ),
    "evidence tsa list": _g(
        "Lists the trusted roots with their fingerprints.",
        "Liste les racines de confiance avec leurs empreintes.",
        (("veltrix evidence tsa list", "See the roots.", "Voir les racines."),),
    ),
    "evidence tsa remove": _g(
        "Stops trusting a root, given by the first characters (8 at least) of its fingerprint.",
        "Retire la confiance à une racine, désignée par les premiers caractères (8 au moins) de son empreinte.",
        (("veltrix evidence tsa remove 3a9f0c21", "Remove a root.", "Retirer une racine."),),
    ),
    # ---------------------------------------------------------------- files, notes
    "file": _g(
        "Adds your own images and documents to an investigation. They are kept as evidence and analysed offline "
        "(metadata, GPS position) by `collect`.",
        "Ajoute vos propres images et documents à une investigation. Ils sont gardés comme preuves et analysés hors "
        "ligne (métadonnées, position GPS) par `collect`.",
        (("veltrix file add photo.jpg -i 1", "Add a photo.", "Ajouter une photo."),),
    ),
    "file add": _g(
        "Adds an image or a document (50 MB at most). Its type is read from its content, not from its name.",
        "Ajoute une image ou un document (50 Mo au plus). Son type est lu dans son contenu, pas dans son nom.",
        (
            ("veltrix file add photo.jpg -i 1", "Add a photo to INV-0001.", "Ajouter une photo à INV-0001."),
            ("veltrix collect 1 -m image -m geo -m document", "Then analyse it.", "Puis l'analyser."),
        ),
        (
            (
                "Files are not scanned for malware: open the originals with care.",
                "Les fichiers ne sont pas analysés contre les logiciels malveillants : ouvrez les originaux avec prudence.",
            ),
        ),
    ),
    "file list": _g(
        "Lists the files added to an investigation.",
        "Liste les fichiers ajoutés à une investigation.",
        (("veltrix file list 1", "See the files.", "Voir les fichiers."),),
    ),
    "note": _g(
        "Notes keep your own words: context, decisions, leads. They are never mixed with the facts.",
        "Les notes gardent vos propres mots : contexte, décisions, pistes. Elles ne sont jamais mêlées aux faits.",
        (('veltrix note add 1 -m "Client confirmed the scope by phone"', "Add a note.", "Ajouter une note."),),
    ),
    "note add": _g(
        "Adds a note to an investigation, optionally about one entity.",
        "Ajoute une note à une investigation, éventuellement sur une entité.",
        (
            ('veltrix note add 1 -m "Registrar contacted"', "A general note.", "Une note générale."),
            (
                'veltrix note add 1 -m "Old server" -a ip:192.0.2.10',
                "A note about one entity.",
                "Une note sur une entité.",
            ),
        ),
    ),
    "note list": _g(
        "Lists the notes of an investigation.",
        "Liste les notes d'une investigation.",
        (
            ("veltrix note list 1", "All the notes.", "Toutes les notes."),
            (
                "veltrix note list 1 -a example.org -q registrar",
                "About one entity, containing a word.",
                "Sur une entité, contenant un mot.",
            ),
        ),
    ),
    "note remove": _g(
        "Removes a note. The audit trail keeps a trace, without its text.",
        "Supprime une note. Le journal d'audit en garde la trace, sans son texte.",
        (("veltrix note remove N-0001", "Remove the first note.", "Supprimer la première note."),),
    ),
    "hypothesis": _g(
        "Hypotheses are possible explanations you want to test. They can be supported or refuted with a reason, "
        "but they always stay hypotheses, never facts.",
        "Les hypothèses sont des explications possibles que vous voulez tester. Elles peuvent être étayées ou réfutées "
        "avec une raison, mais restent toujours des hypothèses, jamais des faits.",
        (
            (
                'veltrix hypothesis add 1 -m "The two domains have the same owner"',
                "Add a hypothesis.",
                "Ajouter une hypothèse.",
            ),
        ),
    ),
    "hypothesis add": _g(
        "Adds a hypothesis, open at first.",
        "Ajoute une hypothèse, ouverte au départ.",
        (
            (
                'veltrix hypothesis add 1 -m "Same operator" -a domain:example.net',
                "About one entity.",
                "Sur une entité.",
            ),
        ),
    ),
    "hypothesis list": _g(
        "Lists the hypotheses of an investigation with their state.",
        "Liste les hypothèses d'une investigation avec leur état.",
        (
            ("veltrix hypothesis list 1", "All of them.", "Toutes."),
            ("veltrix hypothesis list 1 -s open", "Only those still to test.", "Seulement celles encore à tester."),
        ),
    ),
    "hypothesis set": _g(
        "Changes the state of a hypothesis: open, supported or refuted. Supported or refuted needs a reason, "
        "ideally citing the evidence.",
        "Change l'état d'une hypothèse : open (ouverte), supported (étayée) ou refuted (réfutée). Étayée ou réfutée "
        "demande une raison, idéalement en citant les preuves.",
        (
            (
                'veltrix hypothesis set H-0001 -s supported -r "Same name servers (EV-000006)"',
                "Support it, with the evidence.",
                "L'étayer, avec la preuve.",
            ),
        ),
    ),
    "hypothesis remove": _g(
        "Removes a hypothesis.",
        "Supprime une hypothèse.",
        (("veltrix hypothesis remove H-0001", "Remove the first hypothesis.", "Supprimer la première hypothèse."),),
    ),
    # ---------------------------------------------------------------- plugins and presets
    "modules": _g(
        "Modules are the 12 fields of intelligence (domain, IP, email, people…). A module is available when a "
        "plugin provides it.",
        "Les modules sont les 12 domaines de renseignement (domaine, IP, e-mail, personnes…). Un module est disponible "
        "quand un plugin le fournit.",
        (("veltrix modules list", "See the modules.", "Voir les modules."),),
    ),
    "modules list": _g(
        "Lists the modules, their state and the plugins that provide them.",
        "Liste les modules, leur état et les plugins qui les fournissent.",
        (("veltrix modules list", "See the modules.", "Voir les modules."),),
    ),
    "modules info": _g(
        "Shows one module and its plugins.",
        "Affiche un module et ses plugins.",
        (("veltrix modules info threat", "The threat module.", "Le module menaces."),),
    ),
    "plugins": _g(
        "Plugins do the collection. Each one has a method: passive (asks third parties), direct (contacts the "
        "target, only if the scope allows it) or local (reads your files, offline).",
        "Les plugins font la collecte. Chacun a une méthode : passive (interroge des tiers), directe (contacte la cible, "
        "seulement si le périmètre l'autorise) ou locale (lit vos fichiers, hors ligne).",
        (("veltrix plugins list", "See the plugins.", "Voir les plugins."),),
    ),
    "plugins list": _g(
        "Lists the installed plugins, and those that failed to load.",
        "Liste les plugins installés, et ceux qui n'ont pas pu être chargés.",
        (
            ("veltrix plugins list", "All of them.", "Tous."),
            ("veltrix plugins list -m threat", "The plugins of one module.", "Les plugins d'un module."),
            ("veltrix plugins list --method direct", "Those that contact the target.", "Ceux qui contactent la cible."),
            ("veltrix plugins list --needs-key", "Those that need an API key.", "Ceux qui demandent une clé d'API."),
            ("veltrix plugins list --state disabled", "Those you disabled.", "Ceux que vous avez désactivés."),
        ),
    ),
    "plugins info": _g(
        "Shows a plugin: what it collects, its method, its targets and the secrets it needs.",
        "Affiche un plugin : ce qu'il collecte, sa méthode, ses cibles et les secrets dont il a besoin.",
        (("veltrix plugins info dns-records", "About dns-records.", "À propos de dns-records."),),
    ),
    "plugins check": _g(
        "Tests that the plugins can work: their source answers, their key is accepted. It may contact the sources, "
        "but never your targets.",
        "Teste que les plugins peuvent fonctionner : leur source répond, leur clé est acceptée. Elle peut contacter les "
        "sources, mais jamais vos cibles.",
        (
            ("veltrix plugins check", "Test every plugin.", "Tester tous les plugins."),
            ("veltrix plugins check urlhaus", "Test one plugin.", "Tester un plugin."),
        ),
    ),
    "plugins enable": _g(
        "Enables a plugin again in the active profile.",
        "Réactive un plugin dans le profil actif.",
        (("veltrix plugins enable greynoise", "Enable greynoise.", "Activer greynoise."),),
    ),
    "plugins disable": _g(
        "Disables a plugin in the active profile: `collect` will not run it any more.",
        "Désactive un plugin dans le profil actif : `collect` ne le lancera plus.",
        (
            (
                "veltrix plugins disable greynoise",
                "Never send addresses to GreyNoise.",
                "Ne jamais envoyer d'adresse à GreyNoise.",
            ),
        ),
    ),
    "presets": _g(
        "A preset is a named choice of modules and plugins, so you do not repeat -m and -p. It narrows a "
        "collection; it never widens the scope.",
        "Un préréglage est un choix nommé de modules et de plugins, pour ne pas répéter -m et -p. Il restreint une "
        "collecte ; il n'élargit jamais le périmètre.",
        (
            ("veltrix presets list", "See the presets.", "Voir les préréglages."),
            ("veltrix collect 1 --preset threat", "Use one.", "En utiliser un."),
        ),
    ),
    "presets list": _g(
        "Lists the built-in presets and your own.",
        "Liste les préréglages intégrés et les vôtres.",
        (("veltrix presets list", "See them.", "Les voir."),),
        (
            (
                "discreet: no lookup service receives your targets (only DNS, registries and local lists).",
                "discreet : aucun service de recherche ne reçoit vos cibles (seulement le DNS, les registres et les listes locales).",
            ),
        ),
    ),
    "presets show": _g(
        "Shows a preset and the installed plugins it really selects.",
        "Affiche un préréglage et les plugins installés qu'il retient vraiment.",
        (("veltrix presets show discreet", "What discreet runs.", "Ce que lance discreet."),),
    ),
    "presets set": _g(
        "Saves your own preset in the active profile, or replaces it. Give modules, plugins, or both.",
        "Enregistre votre propre préréglage dans le profil actif, ou le remplace. Donnez des modules, des plugins, ou les deux.",
        (
            (
                'veltrix presets set mail -m email -p dns-records -d "Mail configuration"',
                "A preset for mail.",
                "Un préréglage pour la messagerie.",
            ),
            ("veltrix collect 1 --preset mail", "Then use it.", "Puis l'utiliser."),
        ),
        (
            (
                "A built-in name (threat, discreet…) cannot be taken.",
                "Un nom intégré (threat, discreet…) ne peut pas être pris.",
            ),
        ),
    ),
    "presets remove": _g(
        "Removes one of your presets. Built-in presets cannot be removed.",
        "Supprime un de vos préréglages. Les préréglages intégrés ne peuvent pas être supprimés.",
        (("veltrix presets remove mail", "Remove mail.", "Supprimer mail."),),
    ),
    # ---------------------------------------------------------------- audit, configuration, database
    "audit": _g(
        "The audit trail records what was done and by whom: investigations, collections, refusals, reports, "
        "exports. It never records the target values or the text of notes.",
        "Le journal d'audit enregistre ce qui a été fait et par qui : investigations, collectes, refus, rapports, "
        "exports. Il n'enregistre jamais la valeur des cibles ni le texte des notes.",
        (("veltrix audit list", "See the last events.", "Voir les derniers événements."),),
    ),
    "audit list": _g(
        "Lists the recorded events, the newest first.",
        "Liste les événements enregistrés, les plus récents d'abord.",
        (
            ("veltrix audit list", "The last 50 events.", "Les 50 derniers événements."),
            (
                "veltrix audit list -r INV-0001 --since 7d",
                "One investigation, the last 7 days.",
                "Une investigation, sur 7 jours.",
            ),
            (
                "veltrix audit list -a collection.",
                "Every collection event (collection.run, collection.refused).",
                "Tous les événements de collecte (collection.run, collection.refused).",
            ),
            ("veltrix audit list --result refused", "Only the refusals.", "Seulement les refus."),
        ),
    ),
    "config": _g(
        "The configuration holds your settings, in profiles. Secrets (API keys) are kept apart and never shown.",
        "La configuration garde vos réglages, par profils. Les secrets (clés d'API) sont gardés à part et jamais affichés.",
        (("veltrix config show", "See the settings.", "Voir les réglages."),),
    ),
    "config show": _g(
        "Shows the settings in force, secrets masked.",
        "Affiche les réglages en vigueur, secrets masqués.",
        (("veltrix config show", "See the settings.", "Voir les réglages."),),
    ),
    "config path": _g(
        "Shows where the configuration file is.",
        "Affiche où se trouve le fichier de configuration.",
        (("veltrix config path", "Show the path.", "Afficher le chemin."),),
    ),
    "config init": _g(
        "Creates the configuration file with the default profile.",
        "Crée le fichier de configuration avec le profil par défaut.",
        (("veltrix config init", "Create it.", "Le créer."),),
        (
            (
                "--force replaces an existing file, secrets included.",
                "--force remplace un fichier existant, secrets compris.",
            ),
        ),
    ),
    "config get": _g(
        "Shows one setting.",
        "Affiche un réglage.",
        (("veltrix config get network.timeout_seconds", "The network timeout.", "Le délai réseau."),),
    ),
    "config set": _g(
        "Changes one setting of the active profile.",
        "Change un réglage du profil actif.",
        (
            ("veltrix config set language fr", "Always in French.", "Toujours en français."),
            ("veltrix config set output json", "JSON by default.", "JSON par défaut."),
            (
                "veltrix config set network.timeout_seconds 20",
                "Wait up to 20 seconds per request.",
                "Attendre jusqu'à 20 secondes par requête.",
            ),
        ),
    ),
    "config secret": _g(
        "Stores API keys and other secrets, in the system keyring when there is one.",
        "Enregistre les clés d'API et autres secrets, dans le trousseau du système quand il y en a un.",
        (
            ("veltrix config secret set abusech_auth_key", "Store the abuse.ch key.", "Enregistrer la clé abuse.ch."),
            (
                "veltrix config secret set otx_api_key",
                "Store the AlienVault OTX key.",
                "Enregistrer la clé AlienVault OTX.",
            ),
            (
                "veltrix config secret set virustotal_api_key",
                "Store the VirusTotal key.",
                "Enregistrer la clé VirusTotal.",
            ),
        ),
    ),
    "config secret set": _g(
        "Stores a secret. The value is asked without being shown, or read from standard input. Never type it on "
        "the command line: it would stay in your shell history.",
        "Enregistre un secret. La valeur est demandée sans être affichée, ou lue sur l'entrée standard. Ne la tapez "
        "jamais dans la commande : elle resterait dans l'historique du terminal.",
        (
            ("veltrix config secret set abusech_auth_key", "Asked without echo.", "Demandée sans écho."),
            (
                "veltrix config secret set abusech_auth_key --stdin < cle.txt",
                "Read from a file.",
                "Lue dans un fichier.",
            ),
        ),
    ),
    "config secret list": _g(
        "Lists the names of the secrets and where each one comes from, never their value.",
        "Liste les noms des secrets et la provenance de chacun, jamais leur valeur.",
        (("veltrix config secret list", "See the secrets.", "Voir les secrets."),),
    ),
    "config secret remove": _g(
        "Removes a secret from the keyring and from the configuration file.",
        "Supprime un secret du trousseau et du fichier de configuration.",
        (("veltrix config secret remove abusech_auth_key", "Forget the key.", "Oublier la clé."),),
    ),
    "config secret migrate": _g(
        "Moves the secrets written in the configuration file into the system keyring.",
        "Déplace les secrets écrits dans le fichier de configuration vers le trousseau du système.",
        (("veltrix config secret migrate", "Move them.", "Les déplacer."),),
    ),
    "config profile": _g(
        "Profiles are named sets of settings, for example one per client or per mission.",
        "Les profils sont des ensembles de réglages nommés, par exemple un par client ou par mission.",
        (("veltrix config profile list", "See the profiles.", "Voir les profils."),),
    ),
    "config profile list": _g(
        "Lists the profiles and shows the active one.",
        "Liste les profils et montre celui qui est actif.",
        (("veltrix config profile list", "See the profiles.", "Voir les profils."),),
    ),
    "config profile use": _g(
        "Makes a profile active.",
        "Rend un profil actif.",
        (
            ("veltrix config profile use client-a --create", "Create it and use it.", "Le créer et l'utiliser."),
            (
                "veltrix -P client-a collect 1",
                "Use another profile for one command.",
                "Utiliser un autre profil pour une commande.",
            ),
        ),
    ),
    "db": _g(
        "The local database (SQLite) holds the investigations. Its schema is upgraded with each new version.",
        "La base locale (SQLite) contient les investigations. Son schéma évolue avec chaque nouvelle version.",
        (("veltrix db status", "Its state.", "Son état."),),
    ),
    "db status": _g(
        "Shows the revision of the database schema, and whether an upgrade is waiting.",
        "Affiche la révision du schéma de la base, et si une mise à jour attend.",
        (("veltrix db status", "Show it.", "L'afficher."),),
    ),
    "db upgrade": _g(
        "Applies the waiting upgrades of the schema. Commands usually do it themselves when needed.",
        "Applique les mises à jour du schéma en attente. Les commandes le font d'habitude elles-mêmes au besoin.",
        (("veltrix db upgrade", "Upgrade.", "Mettre à jour."),),
    ),
}


def find(path: str) -> Guide | None:
    return GUIDES.get(path)

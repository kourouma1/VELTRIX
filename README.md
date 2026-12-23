<p align="center">
  <img src="docs/assets/veltrix-banner.jpg" alt="VELTRIX — Intelligence Platform" width="820">
</p>

<p align="center">
  <strong>VELTRIX OSINT CLI — le renseignement en sources ouvertes depuis le terminal.</strong><br>
  Des investigations passives, traçables et dans un périmètre défini, pour analystes autorisés.<br>
  <a href="https://kourouma1.github.io/VELTRIX/">Guide en ligne et référence des 82 commandes</a>
</p>

<p align="center">
  <img alt="Statut : préversion" src="https://img.shields.io/badge/statut-pr%C3%A9version-f5c518?style=flat-square&labelColor=111111">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-f5c518?style=flat-square&labelColor=111111&logo=python&logoColor=white">
  <img alt="Typer + Rich" src="https://img.shields.io/badge/Typer%20%2B%20Rich-CLI-f5c518?style=flat-square&labelColor=111111">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-local-f5c518?style=flat-square&labelColor=111111&logo=sqlite&logoColor=white">
</p>

---

> [!WARNING]
> **Usage autorisé uniquement.** VELTRIX OSINT sert à collecter des informations **publiques**, de façon **passive**
> par défaut, dans le cadre d'une mission autorisée : un périmètre écrit, un responsable, une date d'expiration.
> Le contact direct avec les cibles (une page, une poignée de main TLS) n'a lieu que si le périmètre l'autorise.
> Il ne doit pas servir à l'intrusion, à la surveillance clandestine, au harcèlement ni à collecter des données
> personnelles sans base légale. Vous restez responsable du respect des lois applicables (RGPD notamment).

> [!NOTE]
> **Projet en cours de construction.** Ce README décrit l'état réel du dépôt et évoluera à chaque lot livré.
> La version 0.19.0 collecte passivement sur les **domaines, IP, adresses e-mail et pseudonymes** (DNS, RDAP, SPF/DMARC,
> sous-domaines vus dans les journaux de certificats) et compare les cibles à des **listes publiques de menaces**
> (Tor, Feodo Tracker, Spamhaus DROP, OpenPhish) sans les envoyer à leurs mainteneurs, et interroge URLhaus et
> ThreatFox (abuse.ch), AlienVault OTX et VirusTotal avec vos clés. Elle cherche aussi les **comptes publics** portant un pseudonyme sur dix
> plateformes par leurs API et sur **environ 550 sites** avec les règles du projet Sherlock, vérifiées avant chaque usage, sans garder de données personnelles inutiles, et les **liens déclarés ou vérifiés** sur ces comptes (sans
> jamais collecter de publications). Si le périmètre l'autorise, elle identifie aussi les
> **technologies web** et lit le **certificat TLS** d'un site par une requête ordinaire. Elle conserve chaque réponse
> brute comme **preuve** avec son empreinte SHA-256 et la **scelle** (manifeste signé, chaîné et, si vous le souhaitez, **horodaté par une autorité RFC 3161**), relie les entités entre elles, garde les **notes et hypothèses**
> de l'analyste à part des faits et produit des **rapports** JSON, Markdown et HTML, ainsi qu'un **export STIX 2.1**
> (faits observés seulement, marquage TLP) lisible par MISP, OpenCTI et les autres plateformes de renseignement. Elle analyse aussi, **hors ligne
> et dans un processus isolé**, les **images et documents** que l'analyste lui confie (métadonnées EXIF, position GPS,
> métadonnées PDF et Office). Depuis la 0.19.0, la collecte lance plusieurs plugins **en parallèle**, réessaie une
> source momentanément en panne, borne le temps de chaque plugin et **reprend** une collecte interrompue.

## Sommaire

- [Vision](#vision)
- [État du projet](#état-du-projet)
- [Aperçu de la CLI](#aperçu-de-la-cli)
- [Structure du dépôt](#structure-du-dépôt)
- [Démarrage rapide](#démarrage-rapide)
- [Principes de sécurité](#principes-de-sécurité)
- [Documentation](#documentation)
- [Feuille de route](#feuille-de-route)
- [Contribuer](#contribuer)

## Vision

VELTRIX OSINT est une plateforme de renseignement en sources ouvertes. Ce dépôt contient sa **CLI**, `veltrix` : un
programme Python autonome pour le terminal, les scripts et la CI. L'interface web de VELTRIX est développée dans un
dépôt séparé.

VELTRIX OSINT aide un analyste à :

1. **découvrir et collecter** des informations publiques auprès de sources autorisées ;
2. **normaliser et enrichir** des données hétérogènes ;
3. **corréler** les entités (domaines, IP, e-mails, organisations…) et visualiser leurs relations ;
4. **conserver les preuves** avec leur provenance ;
5. **produire des rapports** à partir des données réellement stockées.

Chaque information garde sa source, sa date de collecte, sa méthode et un niveau de confiance. La plateforme distingue
toujours trois niveaux : le **fait observé** (lu dans une source), la **relation inférée** (calculée à partir de
plusieurs observations) et l'**hypothèse** (encore à vérifier). Une inférence n'est jamais présentée comme un fait.

Douze domaines de renseignement sont prévus : personnes, domaines, IP, e-mails, réseaux sociaux, images, documents,
menaces, technologies, géographie, relations et rapports.

## État du projet

| Composant | État |
|---|---|
| **Socle** | 🟢 Configuration et profils, secrets (trousseau système ou fichier), sortie tableau ou JSON, codes de sortie, journalisation, diagnostic (`doctor`). |
| **Investigations** | 🟢 Création avec périmètre autorisé (responsable, motif, cibles, expiration, méthodes), liste, clôture, suppression. Méthode passive toujours autorisée, contact direct seulement avec `--allow-direct`. |
| **Évolution du périmètre** | 🟢 `investigation scope add`, `remove`, `allow-direct`, `passive-only` et `investigation extend` : chaque changement exige un motif (`-r`), reste dans un historique jamais réécrit (`investigation scope history`) et figure dans les rapports. Une investigation clôturée ne change plus ; une investigation expirée doit d'abord être prolongée ; une date de fin n'est jamais avancée. |
| **Collecte passive** | 🟢 Dix-sept plugins intégrés : DNS, RDAP domaine, sous-domaines par Certificate Transparency (crt.sh), DNS inverse, RDAP IP, configuration e-mail (MX, SPF, DMARC), listes de menaces, GreyNoise, Shodan InternetDB, URLhaus, ThreatFox, AlienVault OTX, VirusTotal, pseudonymes (API officielles et environ 550 sites), liens déclarés. |
| **Menaces** | 🟢 `threat-feeds` : listes publiques téléchargées entières et comparées **en local**, la cible n'est jamais envoyée (relais de sortie Tor, serveurs de commande Feodo Tracker d'abuse.ch, réseaux Spamhaus DROP, URL d'hameçonnage OpenPhish). Chaque liste est gardée une heure, vérifiée par son empreinte et conservée comme preuve à chaque collecte. `greynoise` (balayages d'internet vus par GreyNoise) et `internetdb` (ports, noms, produits et vulnérabilités signalées par Shodan) reçoivent l'adresse IP. Aucune clé d'API pour ces trois plugins. Avec une clé abuse.ch gratuite (`veltrix config secret set abusech_auth_key`), `urlhaus` (URL de diffusion de malwares sur un hôte, fichiers téléchargés) et `threatfox` (indicateurs de compromission, famille de malware, confiance du rapporteur) ; la clé part uniquement dans un en-tête et n'est jamais conservée. Avec vos clés, `otx` (rapports « pulses » de la communauté AlienVault OTX, familles de malware et techniques ATT&CK citées) et `virustotal` (verdicts des moteurs de sécurité, catégories, score de la communauté ; consultation seulement, rien n'est jamais soumis à l'analyse, 4 requêtes par minute avec une clé gratuite). Sans clé, ces plugins sont sautés et la collecte le dit. Une inscription sur une liste est un fait sur la liste, pas un verdict sur le propriétaire ; une absence ne prouve rien. |
| **Contact direct** | 🟢 Deux plugins, exécutés seulement si le périmètre l'autorise : `web-tech` (technologies web, en-têtes de sécurité présents ou absents, attributs des cookies, à partir d'une requête HTTPS sur la page d'accueil) et `tls-cert` (certificat du port 443 : noms, émetteur, validité, clé, confiance). Les valeurs des cookies ne sont jamais conservées. |
| **Fichiers de l'analyste** | 🟢 `file add` : images (JPEG, PNG, TIFF, WebP, GIF) et documents (PDF, DOCX, XLSX, PPTX) de 50 Mo au plus, type vérifié sur le contenu, conservés comme preuves et scellés. Trois plugins locaux, sans aucun accès réseau, exécutés dans un processus séparé limité en mémoire, en temps et sans droit d'écriture : `image-meta` (appareil, logiciel, date, auteur, empreinte perceptuelle), `image-gps` (position GPS) et `document-meta` (auteur, logiciel, dates, société, pages, macros présentes ou non). Pas d'analyse antivirus. |
| **Observations** | 🟢 Faits observés avec source, date, validité et niveau de confiance justifié ; historique des exécutions. |
| **Entités et relations** | 🟢 Calculées à partir des observations : relations **observées** (avec leurs preuves) et relations **inférées** (confiance faible, raison explicite, à vérifier), export Graphviz. |
| **Preuves** | 🟢 Chaque réponse brute (HTTP, DNS, certificat TLS) conservée avec son empreinte SHA-256, liée à l'exécution et aux observations ; contacts RDAP retirés avant stockage (empreinte de l'original gardée) ; `evidence verify` détecte un fichier manquant ou modifié. |
| **Notes et hypothèses** | 🟢 Notes et hypothèses de l'analyste (ouverte, étayée, réfutée, avec raison) ; une hypothèse étayée reste une hypothèse, jamais un fait. |
| **Rapports** | 🟢 JSON, Markdown et HTML autonome, générés uniquement à partir des données stockées ; fichiers privés, jamais écrasés sans `--force`. |
| **Scellés** | 🟢 Après chaque collecte, un manifeste de toutes les empreintes est signé (Ed25519) et chaîné au précédent. `evidence verify` détecte un scellé modifié, supprimé ou signé par une autre clé ; `seal-export` et `seal-check` permettent de le vérifier sur une autre machine. |
| **Horodatage certifié** | 🟢 `evidence timestamp` fait horodater un scellé par une autorité RFC 3161 (testé avec FreeTSA et DFN) : seule l'empreinte SHA-256 du manifeste est envoyée. Automatique après chaque collecte si `tsa_url` est réglé. La confiance est explicite : seules les racines épinglées avec `evidence tsa trust` valident un jeton ; un jeton cohérent mais d'une autorité non épinglée est signalé « non fiable » et `evidence verify` échoue (code 7). |
| **Journal d'audit** | 🟢 Investigations, collectes, collectes refusées, rapports, exports et vérifications de preuves, notes et hypothèses, sans jamais enregistrer la valeur des cibles ni le texte des notes. |
| **Console et bannière** | 🟢 Console interactive façon msfconsole (`use INV-0001`, `collect`…), bannière ASCII aléatoire. |
| **Langues** | 🟢 Aide, messages et erreurs en anglais et en français (`--lang fr`), y compris les erreurs de Typer. En JSON, les erreurs restent en anglais pour les scripts. |
| **Personnes** | 🟢 `username-presence` : comptes publics portant un pseudonyme sur GitHub, GitLab, Hacker News, Keybase, Docker Hub, Codeberg, mastodon.social, Bluesky, Lichess et Chess.com, par leurs API publiques officielles (jamais par lecture des pages de profil). Seuls l'adresse du profil, le nom, la date de création et le type sont gardés, y compris dans les preuves, réduites avant stockage. Un compte trouvé n'identifie personne : homonymes, comptes renommés ou usurpés. `username-sites` : le même pseudonyme sur environ 550 autres sites, reconnu sur leurs pages de profil avec les règles du projet [Sherlock](https://github.com/sherlock-project/sherlock) (licence MIT, version figée et vérifiée par empreinte). Avant d'être cru, chaque règle est essayée sur un compte connu et sur un nom inventé au hasard : une règle qui rate le premier ou « trouve » le second est écartée. Une page anti-robots, un refus ou une limite de débit donnent « incertain », jamais « absent ». 16 sites à la fois, une requête par seconde au plus par site. Les pages de profil ne sont jamais gardées, ni dans les observations ni dans les preuves. Les sites pour adultes ne sont pas interrogés. Confiance « faible » : chaque compte est une piste à ouvrir et vérifier. |
| **Réseaux sociaux** | 🟢 `identity-links` : liens que le titulaire d'un compte déclare (site et comptes sociaux sur GitHub et Codeberg, champs Mastodon) et liens vérifiés par la plateforme (rel=me de Mastodon, preuves signées Keybase). Un lien déclaré sur plusieurs plateformes ne compte qu'une fois, avec sa vérification la plus forte. Quand le compte d'un pseudonyme pointe vers un profil détenu par un autre pseudonyme, une piste `links_to_account_of` est proposée (confiance faible). **Aucune publication n'est collectée**, par choix : ce serait de la surveillance. |
| **Mode connecté (API)** | ⚪ Pas commencé : la CLI fonctionne en local uniquement. |

Légende : 🟢 opérationnel · 🟡 partiel ou en préversion · ⚪ pas commencé.

## Aperçu de la CLI

Lancée seule dans un terminal, `veltrix` ouvre une **console interactive** inspirée de msfconsole. Elle affiche d'abord
une bannière : un logo ASCII dessiné avec pyfiglet dans une police tirée au hasard, en dégradé jaune, suivi de vrais
chiffres (plugins, modules disponibles, investigations actives) et d'une astuce.

```text
       =[ veltrix v0.19.0 · VELTRIX OSINT                                ]
+ -- --=[ 21 plugins · 12/12 modules disponibles                         ]
+ -- --=[ 1 investigation(s) active(s) · mode passif                     ]
+ -- --=[ Usage autorisé uniquement : toute collecte exige un périmètre  ]

veltrix > help                        # toutes les commandes et leurs sous-commandes
veltrix > help collect                # aide complète d'une commande
veltrix > use INV-0001
veltrix (INV-0001) > collect
veltrix (INV-0001) > observations list --type email.
veltrix (INV-0001) > relations list --kind inferred
veltrix (INV-0001) > hypothesis add -m "Les deux domaines ont le même exploitant"
veltrix (INV-0001) > evidence verify
veltrix (INV-0001) > report -f rapport.html
```

La même chose en commandes directes, pour les scripts et la CI :

```text
veltrix investigation create \
  --name "Audit example" \
  --purpose "Mission ENG-2026-014, autorisation écrite" \
  --target example.org --target '*.example.net' --target 203.0.113.0/24 --expires 30d
veltrix collect INV-0001                      # toutes les cibles concrètes du périmètre
veltrix collect INV-0001 -t www.example.net   # couverte par *.example.net
veltrix investigation scope add INV-0001 -t example.com -r "Avenant 1 du mandat ENG-2026-014"   # motif obligatoire
veltrix investigation extend INV-0001 -e 30d -r "Mission prolongée jusqu'à fin janvier"
veltrix investigation scope history INV-0001  # chaque changement, sa date, son auteur et son motif
veltrix collect INV-0001 --preset discreet    # préréglage : aucun service de recherche ne reçoit les cibles
veltrix presets list                          # infrastructure, threat, identity, files, quick, discreet + les vôtres
veltrix investigation create --name "Audit web" --purpose "Mission ENG-2026-015, autorisation écrite" \
  --target example.org --expires 7d --allow-direct   # autorise une page et une poignée de main TLS
veltrix collect INV-0002 -m technology        # technologies web, en-têtes de sécurité, cookies
veltrix observations list INV-0002 --type tls.
veltrix --json observations list INV-0001 | jq
veltrix runs list INV-0001                    # exécutions, échecs compris
veltrix entities list INV-0001                # cibles et entités liées
veltrix relations list INV-0001 --dot | dot -Tsvg > graphe.svg
veltrix evidence verify INV-0001              # recalcule les empreintes et vérifie les scellés
veltrix evidence seal-export S-0001 -f scelle.json && veltrix evidence seal-check scelle.json
veltrix evidence timestamp S-0001 --tsa https://freetsa.org/tsr   # horodatage RFC 3161 du scellé
veltrix evidence tsa trust cacert.pem         # épingler la racine de l'autorité, empreinte vérifiée
veltrix file add photo.jpg -i INV-0001       # image ou document, type lu dans son contenu
veltrix collect INV-0001 -m image -m geo -m document   # analyse hors ligne, processus isolé
veltrix relations list INV-0001 --kind inferred        # ex. shares_author, à vérifier
veltrix hypothesis set H-0001 -s supported -r "Mêmes serveurs de noms (EV-000006)"
veltrix report INV-0001 -f rapport.html       # ou -F md, -F json
veltrix report INV-0001 -F stix --tlp green -f lot.json   # partage STIX 2.1, marqué TLP:GREEN
veltrix audit list
veltrix --lang fr --help                      # aide en français
veltrix help collect                          # explication simple, options et exemples d'une commande
veltrix observations list INV-0001 --since 7d --min-confidence 0.6 -q mail   # filtres combinables
veltrix --csv observations list INV-0001 > faits.csv                         # pour un tableur
```

Les données sortent sur stdout (tableau, JSON ou CSV) et les messages sur stderr. Chaque liste a ses filtres
(`--since`, `--search`, `--min-confidence`, `--plugin`…), et `veltrix help COMMANDE` explique une commande en
français simple, avec des exemples. Dans la console, tapez `help collect`.

| Commande | Rôle |
|---|---|
| `veltrix` | Console interactive (dans un terminal) |
| `veltrix collect` | Collecte dans le périmètre autorisé : passive, et directe si le périmètre l'autorise |
| `veltrix presets …` | Préréglages de collecte : choix nommés de modules et de plugins (`collect --preset NOM`) |
| `veltrix observations list` | Faits observés, avec leur source |
| `veltrix runs list` | Historique des exécutions de collecte |
| `veltrix entities list` / `veltrix relations list` | Entités, relations observées et inférées, export Graphviz (`--dot`) |
| `veltrix evidence …` | Preuves : liste, détail, export, vérification des empreintes, scellés signés |
| `veltrix note …` / `veltrix hypothesis …` | Notes et hypothèses de l'analyste |
| `veltrix report` | Rapport HTML, Markdown ou JSON, ou lot STIX 2.1, à partir des données stockées |
| `veltrix investigation …` | Investigations et périmètre autorisé ; `investigation scope …` et `extend` le font évoluer, avec motif et historique |
| `veltrix plugins …` / `veltrix modules …` | Plugins (dont `check` pour tester les sources) et domaines de renseignement |
| `veltrix audit list` | Journal d'audit |
| `veltrix config …` | Réglages, langue, profils et secrets |
| `veltrix doctor` / `veltrix db …` | Diagnostic, schéma de la base locale |

Le détail des options, des plugins, de la politique réseau et des codes de sortie est dans
[`cli/README.md`](cli/README.md).

## Structure du dépôt

```text
.
├── cli/                    # VELTRIX OSINT CLI
│   ├── src/veltrix_cli/    #   domain · services · storage · plugins · commands
│   ├── tests/              #   pytest, données synthétiques
│   └── README.md           #   documentation détaillée de la CLI
├── docs/                   # cahier des charges et ressources (logo)
├── CLAUDE.md               # règles d'ingénierie et de sécurité du projet
├── SECURITY_ARCHITECTURE.md
├── REDTEAM_METHODOLOGY.md
└── PLUGIN_DEVELOPMENT.md
```

## Démarrage rapide

Il faut Python 3.12 ou plus récent et [uv](https://docs.astral.sh/uv/).

```sh
git clone git@github.com:kourouma1/VELTRIX.git
cd VELTRIX/cli
uv sync
uv run veltrix doctor
uv run veltrix --help
```

Pour installer la commande `veltrix` pour votre utilisateur, depuis la racine du dépôt : `uv tool install ./cli`.

Vérifications :

```sh
uv run pytest --cov=veltrix_cli
uv run ruff check . && uv run mypy src && uv run bandit -c pyproject.toml -r src
```

Premiers pas, sur une cible pour laquelle vous avez une autorisation écrite :

```sh
# 1. Une investigation avec son périmètre : responsable, motif, cibles, expiration (30 jours par défaut)
uv run veltrix investigation create -n "Audit ACME" -p "Mission ENG-2026-014, autorisation écrite" \
  -t domain:example.org -t ip:203.0.113.7

# 2. Facultatif : vos clés d'API (demandées sans écho, rangées dans le trousseau)
uv run veltrix config secret set abusech_auth_key     # URLhaus et ThreatFox, gratuite
uv run veltrix config secret set otx_api_key          # AlienVault OTX, gratuite
uv run veltrix config secret set virustotal_api_key   # VirusTotal

# 3. Collecte passive : DNS, RDAP, certificats, listes de menaces, réputation
uv run veltrix collect 1

# 4. Résultats, relations, preuves et rapport
uv run veltrix observations list 1 --type threat.
uv run veltrix relations list 1 --kind inferred
uv run veltrix evidence verify 1
uv run veltrix report 1 -F html -f rapport.html
```

## Principes de sécurité

- **Passif par défaut.** Une investigation n'autorise que la collecte passive, sauf si elle est créée avec
  `--allow-direct`. Le contact direct se limite à des requêtes ordinaires de visiteur : une page HTTPS et une poignée
  de main TLS par cible. Le scan de ports, la force brute et l'exploitation n'existent pas dans VELTRIX.
- **Méthodes imposées à chaque appel réseau.** Un plugin passif ne peut joindre aucune cible du périmètre : il passe par
  des sources tierces. Un plugin direct ne peut joindre que les cibles du périmètre. Une redirection vers un hôte hors
  périmètre n'est pas suivie, elle est enregistrée.
- **Périmètre obligatoire.** Une investigation déclare un responsable, un motif, des cibles et une date d'expiration.
  Les cibles privées, internes ou trop larges sont refusées : IP privées, `.local`, plages plus larges qu'un /16.
- **Traçabilité.** Chaque action sensible est inscrite dans un journal d'audit. Ce journal garde le nombre et le type
  des cibles, jamais leurs valeurs. Chaque changement de périmètre garde en plus son motif et son auteur dans
  l'historique du périmètre, repris par les rapports.
- **Secrets.** Aucune clé n'est écrite dans le code ni commitée. Dans la CLI, un secret passe par une saisie masquée,
  l'entrée standard ou une variable `VELTRIX_SECRET_*`. Il est rangé dans le **trousseau système** quand il en existe
  un (sinon dans le fichier de configuration, lisible par son seul propriétaire), et n'est jamais affiché.
- **Preuves scellées et horodatées.** Les preuves sont signées et chaînées ; toute modification ultérieure est
  détectée. La date d'un scellé vient de l'horloge locale ; pour une date attestée par un tiers, le scellé peut être
  horodaté par une autorité RFC 3161, qui ne reçoit que l'empreinte du manifeste. Seules les autorités dont vous avez
  épinglé la racine sont reconnues.
- **Fichiers non fiables.** Un fichier confié par l'analyste est accepté sur son contenu, jamais sur son nom, puis
  analysé dans un processus séparé, sans réseau fourni, avec des limites de mémoire, de temps et d'écriture. Rien n'y
  est exécuté (ni macro, ni lien, ni objet incorporé). Ses métadonnées sont modifiables par n'importe qui : elles ont
  une confiance « moyenne » et restent des pistes. Les fichiers ne sont pas analysés par un antivirus.
- **Pas de résultats inventés.** Un module non implémenté est affiché comme tel. Une source injoignable donne une
  exécution « en échec » et le code de sortie 8, jamais de données fabriquées.
- **Sorties de plugins non fiables.** Tout ce que renvoie une source est vérifié et nettoyé avant d'être stocké ou
  affiché : séquences d'échappement du terminal, balisage, tailles, URL non HTTPS.
- **Réseau encadré.** Les plugins n'ouvrent aucune connexion eux-mêmes. Le client HTTP n'accepte que le HTTPS vers des
  adresses publiques, vérifie chaque redirection, borne la durée et la taille des réponses, et espace les requêtes.
- **Minimisation.** Les pages de profil ne sont jamais conservées. Les contacts des titulaires de domaine (RDAP) ne sont pas conservés, ni l'adresse du résolveur DNS
  de l'analyste.
- **Données de tiers.** Les règles de détection des sites viennent du projet Sherlock (licence MIT) : elles sont
  livrées avec leur licence, figées à un commit, vérifiées par empreinte et traitées comme des données non fiables.
  Les requêtes portent un User-Agent honnête (`network.user_agent`), jamais celui d'un navigateur.
- **Données de test synthétiques.** Les tests n'utilisent que des valeurs réservées : `example.org` (RFC 2606),
  `203.0.113.0/24` (RFC 5737) et `2001:db8::/32` (RFC 3849).

Le modèle de sécurité complet est décrit dans [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md).

## Documentation

| Document | Contenu |
|---|---|
| [`cli/README.md`](cli/README.md) | Installation, commandes, configuration, secrets et codes de sortie de la CLI |
| [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md) | Architecture et contrôles de sécurité |
| [`REDTEAM_METHODOLOGY.md`](REDTEAM_METHODOLOGY.md) | Méthodologie d'évaluation autorisée |
| [`PLUGIN_DEVELOPMENT.md`](PLUGIN_DEVELOPMENT.md) | Écriture de plugins de collecte |
| [`CLAUDE.md`](CLAUDE.md) | Règles d'ingénierie du projet |

## Feuille de route

- [x] Socle : configuration, profils, secrets, sortie JSON, codes de sortie, diagnostic
- [x] Investigations avec périmètre autorisé et journal d'audit
- [x] Contrat de plugin et détection automatique
- [x] Premiers modules passifs : domaine (DNS, RDAP), IP (DNS inverse, RDAP), e-mail (MX, SPF, DMARC)
- [x] Observations avec provenance, validité et niveau de confiance
- [x] Console interactive, bannière et aide en français
- [x] Sous-domaines passifs (journaux de transparence des certificats)
- [x] Corrélation des entités et graphe de relations (observées / inférées)
- [x] Rapports JSON, Markdown et HTML
- [x] Preuves brutes avec empreinte SHA-256, notes et hypothèses de l'analyste
- [x] Erreurs traduites en français
- [x] Contact direct autorisé par le périmètre : technologies web, en-têtes de sécurité, certificat TLS
- [x] Scellés signés et chaînés des preuves, vérifiables hors ligne
- [x] Secrets dans le trousseau système
- [x] Images et documents de l'analyste : métadonnées, position GPS, analyse isolée hors ligne
- [x] Horodatage certifié des scellés (RFC 3161), racines d'autorités épinglées
- [x] Module menaces : listes publiques comparées en local, réputation IP (GreyNoise, Shodan InternetDB)
- [x] Sources de menaces à clé d'API : URLhaus et ThreatFox (abuse.ch)
- [x] Autres sources à clé : AlienVault OTX et VirusTotal (consultation seulement)
- [x] Aide détaillée de chaque commande avec exemples (`veltrix help COMMANDE`), filtres sur toutes les listes, sortie CSV
- [x] Préréglages de collecte (`--preset`), intégrés ou personnels, dont un mode discret
- [x] Export STIX 2.1 avec marquage TLP (faits observés seulement, sans indicateurs ni inférences)
- [x] Module personnes : présence d'un pseudonyme sur dix plateformes, avec minimisation des données
- [x] Pseudonymes sur environ 550 sites avec les règles de Sherlock, contrôle des faux positifs, en parallèle
- [ ] Suite du [plan d'amélioration](ROADMAP.md) : robustesse réseau, vulnérabilités, empreintes de fichiers, infrastructure, corrélation
- [x] Module réseaux sociaux : liens déclarés et vérifiés, sans collecte de publications
- [x] Évolution du périmètre dans le temps : ajout et retrait de cibles, prolongation, contact direct, avec motif et historique
- [ ] Mode connecté à l'API VELTRIX

## Contribuer

Le projet avance par petits lots, testés et documentés. Avant toute contribution :

1. lisez [`CLAUDE.md`](CLAUDE.md) et [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md) ;
2. ajoutez des tests avec des données synthétiques uniquement ;
3. ne commitez ni secret ni donnée d'investigation réelle.

**Licence :** pas encore définie. Tant qu'aucune licence n'est publiée, tous les droits sont réservés.

---

<p align="center"><sub>VELTRIX OSINT — See Beyond. Connect Intelligence.</sub></p>

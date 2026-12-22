<p align="center">
  <img src="docs/assets/veltrix-banner.jpg" alt="VELTRIX — Intelligence Platform" width="820">
</p>

<p align="center">
  <strong>VELTRIX OSINT CLI — le renseignement en sources ouvertes depuis le terminal.</strong><br>
  Des investigations passives, traçables et dans un périmètre défini, pour analystes autorisés.
</p>

<p align="center">
  <img alt="Statut : préversion" src="https://img.shields.io/badge/statut-pr%C3%A9version-f5c518?style=flat-square&labelColor=111111">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-f5c518?style=flat-square&labelColor=111111&logo=python&logoColor=white">
  <img alt="Typer + Rich" src="https://img.shields.io/badge/Typer%20%2B%20Rich-CLI-f5c518?style=flat-square&labelColor=111111">
  <img alt="SQLite" src="https://img.shields.io/badge/SQLite-local-f5c518?style=flat-square&labelColor=111111&logo=sqlite&logoColor=white">
</p>

---

> [!WARNING]
> **Usage autorisé uniquement.** VELTRIX OSINT sert à collecter des informations **publiques**, de façon **passive**,
> dans le cadre d'une mission autorisée : un périmètre écrit, un responsable, une date d'expiration.
> Il ne doit pas servir à l'intrusion, à la surveillance clandestine, au harcèlement ni à collecter des données
> personnelles sans base légale. Vous restez responsable du respect des lois applicables (RGPD notamment).

> [!NOTE]
> **Projet en cours de construction.** Ce README décrit l'état réel du dépôt et évoluera à chaque lot livré.
> La CLI fournit aujourd'hui son socle (configuration, investigations, audit, plugins) : **aucun module de collecte
> n'est encore branché**.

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
| **Socle** | 🟢 Configuration et profils, secrets, sortie tableau ou JSON, codes de sortie, journalisation, diagnostic (`doctor`). |
| **Investigations** | 🟢 Création avec périmètre autorisé (responsable, motif, cibles, expiration, méthode passive), liste, clôture, suppression. |
| **Journal d'audit** | 🟢 Chaque création, clôture et suppression est enregistrée dans la base locale. |
| **Plugins** | 🟡 Contrat et détection automatique en place ; aucun plugin de collecte livré, aucune commande ne les exécute encore. |
| **Modules de collecte** | ⚪ Domaine, IP, e-mail… pas encore implémentés. |
| **Observations, preuves, rapports** | ⚪ Pas commencés. |
| **Mode connecté (API)** | ⚪ Pas commencé : la CLI fonctionne en local uniquement. |

Légende : 🟢 opérationnel · 🟡 partiel ou en préversion · ⚪ pas commencé.

## Aperçu de la CLI

La CLI fonctionne sans serveur, avec une base SQLite locale. Les données sortent sur stdout (tableau ou JSON) et les
messages sur stderr, ce qui permet de l'enchaîner avec `jq` ou de l'utiliser en CI.

```text
veltrix doctor                             # vérifie l'installation
veltrix config secret set shodan_api_key   # secret saisi sans écho, jamais affiché
veltrix investigation create \
  --name "Audit example" \
  --purpose "Mission ENG-2026-014, autorisation écrite" \
  --target domain:example.org --target 203.0.113.0/24 --expires 30d
veltrix --json investigation list | jq
veltrix audit list
veltrix modules list                       # les 12 domaines et leur état
```

| Commande | Rôle |
|---|---|
| `veltrix version` | Version de la CLI et de Python |
| `veltrix doctor` | Diagnostic de l'installation |
| `veltrix config …` | Réglages, profils et secrets |
| `veltrix investigation …` | Investigations et périmètre autorisé |
| `veltrix audit list` | Journal d'audit |
| `veltrix plugins …` / `veltrix modules …` | Plugins installés et domaines de renseignement |
| `veltrix db status \| upgrade` | Schéma de la base locale |

Le détail des options, des codes de sortie et de la configuration est dans [`cli/README.md`](cli/README.md).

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
uv run ruff check . && uv run mypy src tests && uv run bandit -c pyproject.toml -r src
```

## Principes de sécurité

- **Passif par défaut.** Les méthodes actives sont refusées tant qu'un mécanisme d'autorisation explicite et
  documenté n'existe pas.
- **Périmètre obligatoire.** Une investigation déclare un responsable, un motif, des cibles et une date d'expiration.
  Les cibles privées, internes ou trop larges sont refusées : IP privées, `.local`, plages plus larges qu'un /16.
- **Traçabilité.** Chaque action sensible est inscrite dans un journal d'audit. Ce journal garde le nombre et le type
  des cibles, jamais leurs valeurs.
- **Secrets.** Aucune clé n'est écrite dans le code ni commitée. Dans la CLI, un secret passe par une saisie masquée,
  l'entrée standard ou une variable `VELTRIX_SECRET_*`. Il n'est jamais affiché et le fichier de configuration est
  lisible par son seul propriétaire (0600).
- **Pas de résultats inventés.** Un module non implémenté est affiché comme tel ; la CLI n'affiche jamais de données
  fabriquées.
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
- [ ] Premiers modules passifs : domaine (DNS, RDAP), IP (DNS inverse, ASN), e-mail (MX, SPF, DMARC)
- [ ] Observations avec provenance et niveau de confiance
- [ ] Preuves, corrélation des entités et graphe de relations
- [ ] Rapports JSON, HTML et PDF
- [ ] Chiffrement des secrets ou trousseau système
- [ ] Mode connecté à l'API VELTRIX

## Contribuer

Le projet avance par petits lots, testés et documentés. Avant toute contribution :

1. lisez [`CLAUDE.md`](CLAUDE.md) et [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md) ;
2. ajoutez des tests avec des données synthétiques uniquement ;
3. ne commitez ni secret ni donnée d'investigation réelle.

**Licence :** pas encore définie. Tant qu'aucune licence n'est publiée, tous les droits sont réservés.

---

<p align="center"><sub>VELTRIX OSINT — See Beyond. Connect Intelligence.</sub></p>

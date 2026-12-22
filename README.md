<p align="center">
  <img src="docs/assets/veltrix-banner.jpg" alt="VELTRIX — Intelligence Platform" width="820">
</p>

<p align="center">
  <strong>Plateforme de renseignement en sources ouvertes (OSINT) pour analystes autorisés.</strong><br>
  Une interface web et une CLI pour mener des investigations passives, traçables et dans un périmètre défini.
</p>

<p align="center">
  <img alt="Statut : préversion" src="https://img.shields.io/badge/statut-pr%C3%A9version-f5c518?style=flat-square&labelColor=111111">
  <img alt="Python 3.12+" src="https://img.shields.io/badge/Python-3.12%2B-f5c518?style=flat-square&labelColor=111111&logo=python&logoColor=white">
  <img alt="Next.js 16" src="https://img.shields.io/badge/Next.js-16-f5c518?style=flat-square&labelColor=111111&logo=nextdotjs&logoColor=white">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-strict-f5c518?style=flat-square&labelColor=111111&logo=typescript&logoColor=white">
</p>

---

> [!WARNING]
> **Usage autorisé uniquement.** VELTRIX OSINT sert à collecter des informations **publiques**, de façon **passive**,
> dans le cadre d'une mission autorisée : un périmètre écrit, un responsable, une date d'expiration.
> Il ne doit pas servir à l'intrusion, à la surveillance clandestine, au harcèlement ni à collecter des données
> personnelles sans base légale. Vous restez responsable du respect des lois applicables (RGPD notamment).

> [!NOTE]
> **Projet en cours de construction.** Ce README décrit l'état réel du dépôt et évoluera à chaque lot livré.
> Aucune collecte OSINT n'est encore branchée : l'interface web tourne sur une API de démonstration, et la CLI fournit
> son socle (configuration, investigations, audit) sans module de collecte.

## Sommaire

- [Vision](#vision)
- [État du projet](#état-du-projet)
- [Aperçu des interfaces](#aperçu-des-interfaces)
- [Structure du dépôt](#structure-du-dépôt)
- [Démarrage rapide](#démarrage-rapide)
- [Principes de sécurité](#principes-de-sécurité)
- [Documentation](#documentation)
- [Feuille de route](#feuille-de-route)
- [Contribuer](#contribuer)

## Vision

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

| Composant | Dossier | État |
|---|---|---|
| **Interface web** | [`web/frontend`](web/frontend) | 🟡 Préversion. Toutes les pages existent, branchées sur une **API de démonstration** (données fictives). |
| **CLI** | [`cli`](cli) | 🟡 Socle livré : configuration, profils, secrets, investigations avec périmètre, journal d'audit, système de plugins, diagnostic. **Aucun module de collecte.** |
| **Backend / API** | `web/backend` | ⚪ Pas commencé. Le contrat d'API attendu est documenté côté frontend. |
| **Plugins de collecte** | — | ⚪ Seul le contrat des plugins existe, dans la CLI. |
| **Workers asynchrones** | — | ⚪ Pas commencé. |

Légende : 🟢 opérationnel · 🟡 partiel ou en préversion · ⚪ pas commencé.

## Aperçu des interfaces

### Interface web (`web/frontend`)

Application Next.js à thème sombre et charte jaune, en anglais et en français. Elle comprend :

- **Partie publique** :
  - une page d'accueil avec un champ d'aperçu gratuit (domaine, IP, URL) ;
  - l'inscription et la connexion, avec double authentification ;
  - une **académie OSINT** de 20 leçons avec quiz.
- **Espace analyste** :
  - un tableau de bord et un centre de commandement avec globe 3D ;
  - les investigations : entités, observations, relations, graphe 2D/3D, chronologie, preuves, sources, rapports ;
  - les tâches, les plugins, les intégrations, les utilisateurs, le journal d'audit et les paramètres.
- **États prévus partout** : chargement, vide, erreur et succès. Les contrôles d'accessibilité (axe) font partie des
  tests de bout en bout.

Les données affichées viennent d'une **API de démonstration**, active seulement en développement. Elle n'est jamais
incluse dans un build de production : un script le vérifie.

### CLI (`cli`)

Programme Python autonome, `veltrix`, pensé pour le terminal, les scripts et la CI. Il fonctionne sans serveur, avec une
base SQLite locale.

```text
veltrix doctor                         # vérifie l'installation
veltrix config secret set shodan_api_key   # secret saisi sans écho, jamais affiché
veltrix investigation create \
  --name "Audit example" \
  --purpose "Mission ENG-2026-014, autorisation écrite" \
  --target domain:example.org --target 203.0.113.0/24 --expires 30d
veltrix --json investigation list | jq
veltrix audit list
```

Le détail des commandes, des codes de sortie et de la configuration est dans [`cli/README.md`](cli/README.md).

## Structure du dépôt

```text
.
├── cli/                    # VELTRIX OSINT CLI (Python, Typer, SQLAlchemy)
│   ├── src/veltrix_cli/    #   domain · services · storage · plugins · commands
│   └── tests/              #   pytest, données synthétiques
├── web/
│   ├── frontend/           # VELTRIX OSINT WEB (Next.js, React, TypeScript, Tailwind)
│   │   └── docs/design/    #   plan de design, contrat d'API, rapport de validation
│   └── backend/            # API FastAPI (à venir)
├── docs/                   # cahiers des charges et ressources (logo)
├── CLAUDE.md               # règles d'ingénierie et de sécurité du projet
├── SECURITY_ARCHITECTURE.md
├── REDTEAM_METHODOLOGY.md
└── PLUGIN_DEVELOPMENT.md
```

## Démarrage rapide

### Interface web

Il faut Node.js 24 ou plus récent et npm 11 ou plus récent.

```sh
cd web/frontend
npm install
NEXT_PUBLIC_VELTRIX_API_MODE=mock npm run dev
```

Ouvrez ensuite <http://localhost:3000/welcome>. En mode démonstration, n'importe quel mot de passe de 12 caractères ou
plus est accepté. Le code de double authentification est n'importe quel code à 6 chiffres, sauf `000000`.

| Identifiant | Rôle |
|---|---|
| `jpetit` | Administrateur (avec double authentification) |
| `cdurand` | Analyste (avec double authentification) |
| `nbernard` | Lecteur |

Ces comptes sont fictifs et n'existent que dans l'API de démonstration.

Vérifications :

```sh
npm run check        # types, lint, tests unitaires
npm run test:e2e     # Playwright (ordinateur et mobile) + axe
```

### CLI

Il faut Python 3.12 ou plus récent et [uv](https://docs.astral.sh/uv/).

```sh
cd cli
uv sync
uv run veltrix doctor
uv run veltrix --help
```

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
- **Pas de résultats inventés.** Quand une source n'est pas branchée, l'interface et la CLI le disent au lieu d'afficher
  des données fabriquées.
- **Données de test synthétiques.** Les tests n'utilisent que des valeurs réservées : `example.org` (RFC 2606),
  `203.0.113.0/24` (RFC 5737) et `2001:db8::/32` (RFC 3849).

Le modèle de sécurité complet est décrit dans [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md).

## Documentation

| Document | Contenu |
|---|---|
| [`cli/README.md`](cli/README.md) | Installation, commandes, configuration, secrets et codes de sortie de la CLI |
| [`web/frontend/README.md`](web/frontend/README.md) | Commandes et conventions du frontend |
| [`web/frontend/docs/design/DESIGN_PLAN.md`](web/frontend/docs/design/DESIGN_PLAN.md) | Plan de design, écrans et écarts documentés |
| [`web/frontend/docs/design/API_CONTRACT.md`](web/frontend/docs/design/API_CONTRACT.md) | Contrat d'API attendu par le frontend |
| [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md) | Architecture et contrôles de sécurité |
| [`REDTEAM_METHODOLOGY.md`](REDTEAM_METHODOLOGY.md) | Méthodologie d'évaluation autorisée |
| [`PLUGIN_DEVELOPMENT.md`](PLUGIN_DEVELOPMENT.md) | Écriture de plugins de collecte |
| [`CLAUDE.md`](CLAUDE.md) | Règles d'ingénierie du projet |

## Feuille de route

- [x] Interface web complète, branchée sur une API de démonstration
- [x] Page d'accueil publique, inscription et académie OSINT
- [x] Socle de la CLI : configuration, investigations avec périmètre, audit, plugins
- [ ] CLI : premiers modules passifs (domaine, IP, e-mail), observations et sources
- [ ] CLI : preuves, corrélation et rapports (JSON, HTML, PDF)
- [ ] Backend FastAPI, PostgreSQL et authentification réelle
- [ ] Workers Celery/Redis pour les tâches longues
- [ ] Branchement de l'interface web sur l'API réelle
- [ ] Déploiement : Docker Compose, Nginx, CI

## Contribuer

Le projet avance par petits lots, testés et documentés. Avant toute contribution :

1. lisez [`CLAUDE.md`](CLAUDE.md) et [`SECURITY_ARCHITECTURE.md`](SECURITY_ARCHITECTURE.md) ;
2. ajoutez des tests avec des données synthétiques uniquement ;
3. ne commitez ni secret ni donnée d'investigation réelle.

**Licence :** pas encore définie. Tant qu'aucune licence n'est publiée, tous les droits sont réservés.

---

<p align="center"><sub>VELTRIX OSINT — See Beyond. Connect Intelligence.</sub></p>

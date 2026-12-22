# PLUGIN_DEVELOPMENT.md

# VELTRIX OSINT — Plugin Development Standard

**Version :** 1.0.0  
**Langage :** Python 3.12+  
**Architecture :** Modular Plugin System

## 1. Objectif

Définir un standard commun pour le développement des plugins VELTRIX OSINT.

Tous les plugins doivent respecter le contrat du Core Engine et être compatibles avec les interfaces Web et CLI.

Aucune logique métier centrale ne doit être dupliquée dans les plugins.

## 2. Catégories de plugins

Les catégories initiales sont :

| Catégorie | Responsabilité |
|---|---|
| People Intelligence | Recherche d'informations publiques sur des personnes |
| Domain Intelligence | Analyse passive des domaines |
| IP Intelligence | Informations sur les IP publiques |
| Email Intelligence | Vérifications techniques des emails |
| Social Intelligence | Analyse de contenus sociaux publics |
| Image Intelligence | Métadonnées et analyse d'images |
| Document Intelligence | Extraction de métadonnées |
| Threat Intelligence | Analyse des indicateurs de menace |
| Technology Intelligence | Identification passive des technologies |
| Geo Intelligence | Analyse de données géographiques |
| Reporting | Génération des rapports |

## 3. Architecture du plugin

Chaque plugin doit respecter une interface commune.

Exemple de contrat :

```python
from abc import ABC, abstractmethod
from typing import Any

class BaseOSINTPlugin(ABC):
    name: str
    version: str
    description: str
    category: str
    supported_targets: list[str]

    @abstractmethod
    async def validate(
        self,
        target: str,
        config: dict[str, Any]
    ) -> None:
        pass

    @abstractmethod
    async def execute(
        self,
        context: Any,
        target: str,
        config: dict[str, Any]
    ) -> list[Any]:
        pass

    async def health_check(self) -> dict[str, Any]:
        return {"status": "ok"}
```

Le contrat définitif doit être placé dans `veltrix_core`.

Les plugins doivent importer les modèles et exceptions du Core Engine.

## 4. Structure des dossiers

```text
plugins/
├── people/
├── domain/
│   ├── dns/
│   ├── whois/
│   └── certificates/
├── ip/
├── email/
├── social/
├── image/
├── document/
├── threat/
├── technology/
├── geo/
└── reporting/
```

Structure interne recommandée :

```text
domain_dns/
├── plugin.py
├── manifest.yaml
├── config.py
├── schemas.py
├── exceptions.py
├── README.md
└── tests/
    ├── test_manifest.py
    ├── test_validation.py
    ├── test_execution.py
    └── test_security.py
```

## 5. Manifeste obligatoire

Chaque plugin doit posséder un fichier `manifest.yaml`.

Exemple :

```yaml
name: domain_dns
version: 1.0.0
api_version: "1"
category: domain

description: "Passive DNS intelligence"

entrypoint: "plugin:DomainDNSPlugin"

supported_targets:
  - domain

permissions:
  network:
    enabled: true
    schemes:
      - https
    destinations:
      - public-dns-resolver.example

  filesystem:
    read: false
    write: false

secrets: []

limits:
  timeout_seconds: 20
  max_results: 200
  max_response_bytes: 1048576

safety:
  mode: passive
  active_operations: false
```

Le Plugin Manager doit valider ce manifeste avant toute activation.

## 6. Cycle de vie

États possibles :

- discovered
- validated
- enabled
- disabled
- failed
- quarantined

Le Plugin Manager doit permettre :

- Découverte.
- Validation.
- Activation.
- Désactivation.
- Vérification de santé.
- Gestion des versions.
- Gestion des permissions.
- Mise en quarantaine.
- Révocation.

## 7. Cycle d'exécution

1. Réception de la demande.
2. Vérification de l'utilisateur.
3. Vérification de l'investigation.
4. Vérification des permissions.
5. Validation de la cible.
6. Chargement du plugin.
7. Exécution dans un worker contrôlé.
8. Validation du résultat.
9. Normalisation par le Core Engine.
10. Enregistrement des observations.
11. Journalisation.
12. Transmission des résultats aux interfaces.

Les plugins ne doivent pas écrire directement dans les tables métier.

## 8. Normalisation des résultats

Chaque résultat doit être transformable en observation canonique.

Exemple :

```json
{
  "entity_type": "domain",
  "value": "example.org",
  "observation_type": "dns_record",
  "source_name": "Public DNS resolver",
  "source_url": null,
  "collected_at": "2026-12-21T12:00:00Z",
  "method": "passive_dns_lookup",
  "confidence": 0.95,
  "verification_status": "observed"
}
```

Chaque observation doit conserver :

- Valeur.
- Type.
- Source.
- Date de collecte.
- Méthode.
- Niveau de confiance.
- Statut de vérification.

Distinguer les faits observés, les relations inférées et les hypothèses.

## 9. Configuration

Utiliser Pydantic pour valider les configurations.

Exemple :

```python
from pydantic import BaseModel, Field

class DomainDNSConfig(BaseModel):
    timeout_seconds: int = Field(
        default=10,
        ge=1,
        le=30
    )

    max_results: int = Field(
        default=100,
        ge=1,
        le=500
    )
```

Les secrets doivent provenir du gestionnaire central de configuration.

Ne jamais intégrer une clé API dans le code.

## 10. Gestion des erreurs

Prévoir des exceptions spécifiques :

- PluginConfigurationError
- PluginPermissionError
- PluginTargetValidationError
- PluginExecutionError
- PluginTimeoutError
- PluginDependencyError

Les erreurs doivent être compréhensibles et ne jamais exposer les secrets.

Un plugin défaillant ne doit pas arrêter toute l'application.

## 11. Exigences de sécurité

Chaque plugin doit respecter les règles suivantes :

- Permissions minimales.
- Validation des entrées.
- Protection SSRF.
- Timeouts obligatoires.
- Limites de ressources.
- Validation des réponses externes.
- Gestion sécurisée des secrets.
- Journalisation.
- Isolation lorsque possible.
- Absence d'accès direct à la base métier.

Interdictions :

- Contournement d'authentification.
- Collecte de données privées non autorisée.
- Exécution de commandes arbitraires à partir d'entrées utilisateur.
- Chargement de code distant non vérifié.
- Désactivation de TLS.
- Modification des journaux d'audit.
- Mécanismes de persistance ou de dissimulation.

## 12. Tests obligatoires

Chaque plugin doit comporter :

- Tests unitaires.
- Tests de validation.
- Tests d'intégration.
- Tests de permissions.
- Tests de timeout.
- Tests de limites de taille.
- Tests de gestion des erreurs.
- Tests de sécurité.
- Tests de normalisation.

Les tests ne doivent pas dépendre de services tiers en direct.

Utiliser des mocks et fixtures.

## 13. Qualité du code

Outils obligatoires :

- Pytest.
- Ruff.
- Mypy.
- Bandit.
- Semgrep.
- pip-audit.

Exigences :

- Typage explicite.
- Code asynchrone lorsque pertinent.
- Fonctions courtes.
- Responsabilités séparées.
- Documentation.
- Dépendances minimales.
- Compatibilité avec la version supportée du Core Engine.

## 14. Versionnement

Utiliser Semantic Versioning :

```text
MAJOR.MINOR.PATCH
```

Chaque plugin doit déclarer sa version d'API compatible.

Une version incompatible doit être refusée par le Plugin Manager.

## 15. Documentation obligatoire

Chaque plugin doit documenter :

- Objectif.
- Fonctionnement.
- Sources utilisées.
- Types de cibles.
- Permissions.
- Configuration.
- Limites.
- Schéma des résultats.
- Erreurs possibles.
- Conditions d'utilisation des sources.
- Exemples CLI.
- Exemples Web.
- Tests.

## 16. Checklist avant fusion

- [ ] Contrat officiel respecté.
- [ ] Manifeste valide.
- [ ] Permissions minimales.
- [ ] Configuration validée.
- [ ] Résultats normalisés.
- [ ] Provenance conservée.
- [ ] Gestion des erreurs.
- [ ] Tests unitaires passés.
- [ ] Tests de sécurité passés.
- [ ] Aucun secret dans le code.
- [ ] Documentation disponible.
- [ ] Intégration Web vérifiée.
- [ ] Intégration CLI vérifiée.
- [ ] Audit opérationnel.

## 17. Definition of Done

Un plugin est considéré comme terminé uniquement lorsque :

- Il est découvert par le Plugin Manager.
- Son manifeste est validé.
- Ses permissions sont vérifiées.
- Son exécution est contrôlée.
- Ses résultats sont normalisés.
- Ses tests passent.
- Ses erreurs sont correctement gérées.
- Sa documentation est complète.
- Son intégration au Core Engine est fonctionnelle.

**Règle finale :** aucun plugin ne doit contourner les règles de sécurité ou les mécanismes de contrôle du Core Engine.
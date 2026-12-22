# REDTEAM_METHODOLOGY.md

# VELTRIX OSINT — Red Team Methodology

**Version :** 1.0.0  
**Statut :** Référentiel opérationnel

## 1. Objectif

Définir une méthodologie professionnelle pour évaluer la sécurité de VELTRIX OSINT et des systèmes explicitement autorisés.

Les évaluations doivent être contrôlées, documentées, reproductibles et non destructives par défaut.

## 2. Règles d'engagement

Avant toute évaluation active, obtenir :

- Une autorisation écrite.
- L'identité du propriétaire des actifs.
- Le périmètre exact.
- Les systèmes exclus.
- Les opérations autorisées.
- Les limites de test.
- La fenêtre d'intervention.
- Un contact d'urgence.
- Une procédure d'arrêt.

Sans autorisation vérifiable, les opérations restent passives.

## 3. Modes d'évaluation

### 3.1 Passive Assessment

- Analyse de sources publiques.
- Revue de configuration.
- Analyse des dépendances.
- Analyse du code source.
- Vérification des métadonnées accessibles.
- Étude de l'exposition publique.

Aucune exploitation intrusive.

### 3.2 Controlled Assessment

Tests contrôlés sur un environnement de laboratoire ou de staging.

Utiliser des comptes de test et des données synthétiques.

### 3.3 Authorized Production Assessment

Évaluation en production uniquement avec autorisation explicite.

Privilégier les tests non destructifs.

Exclure par défaut :

- Déni de service.
- Exfiltration de données.
- Persistance.
- Altération de données.
- Actions furtives.

## 4. Cycle d'évaluation

### Phase 1 — Reconnaissance

Objectifs :

- Identifier les actifs autorisés.
- Comprendre l'architecture.
- Identifier les technologies.
- Examiner les informations publiques.
- Cartographier les surfaces d'exposition.

Livrable : inventaire des actifs.

### Phase 2 — Threat Modeling

Identifier :

- Les actifs sensibles.
- Les frontières de confiance.
- Les acteurs potentiels.
- Les vecteurs d'attaque.
- Les impacts possibles.

Utiliser STRIDE.

Livrable : registre des menaces.

### Phase 3 — Security Assessment

Examiner :

- Authentification.
- Autorisation.
- Gestion des sessions.
- Sécurité API.
- Validation des entrées.
- Gestion des fichiers.
- Sécurité réseau.
- Isolation des plugins.
- Sécurité des workers.
- Protection de la base de données.
- Gestion des secrets.

Livrable : résultats techniques documentés.

### Phase 4 — Validation contrôlée

Valider les faiblesses identifiées dans un environnement autorisé.

Chaque test doit avoir :

- Un objectif.
- Des préconditions.
- Une procédure approuvée.
- Un résultat attendu.
- Un critère d'arrêt.

Ne pas réaliser d'action destructive.

### Phase 5 — Analyse des risques

Chaque constat doit inclure :

- Identifiant.
- Titre.
- Description.
- Actif affecté.
- Sévérité.
- Impact.
- Conditions de reproduction.
- Preuve expurgée.
- Recommandation.
- Statut.

Distinguer les vulnérabilités confirmées des hypothèses.

### Phase 6 — Reporting

Produire :

- Un résumé exécutif.
- Le périmètre.
- La méthodologie.
- Les constats.
- Les preuves.
- Les risques.
- Les recommandations.
- Le plan de remédiation.

### Phase 7 — Retest

Après correction :

- Reproduire le test initial.
- Vérifier la correction.
- Vérifier les régressions.
- Mettre à jour le statut.

## 5. Domaines de contrôle VELTRIX OSINT

### Core Engine

- Centralisation des règles métier.
- Isolation des modules.
- Validation des observations.
- Gestion des erreurs.
- Traçabilité des sources.

### API

- Authentification.
- Autorisation par ressource.
- Protection IDOR/BOLA.
- Validation des entrées.
- Rate limiting.
- Gestion des erreurs.

### Collecteurs OSINT

- Protection SSRF.
- Validation des URLs.
- Contrôle des redirections.
- Limitation des réponses.
- Timeouts.
- Validation des sources.

### Plugins

- Permissions.
- Isolation.
- Gestion des dépendances.
- Contrôle des ressources.
- Journalisation.
- Désactivation et révocation.

### CLI

- Protection des secrets.
- Gestion des permissions.
- Validation des arguments.
- Sorties JSON fiables.
- Codes de sortie Unix.
- Sécurité du mode standalone.

### Infrastructure

- Configuration Docker.
- PostgreSQL.
- Redis.
- Workers.
- Nginx.
- TLS.
- Sauvegardes.
- Monitoring.

## 6. Échelle de sévérité

| Niveau | Description |
|---|---|
| Critical | Compromission majeure ou exposition massive |
| High | Atteinte importante à la sécurité |
| Medium | Impact limité ou conditions spécifiques |
| Low | Faiblesse à impact réduit |
| Informational | Observation ou amélioration |

La sévérité doit être justifiée par les conditions réelles et l'impact métier.

## 7. Règles d'arrêt

Interrompre immédiatement l'évaluation si :

- Un service devient instable.
- Des données non prévues sont découvertes.
- Une action risque de supprimer ou modifier des données.
- Le périmètre est incertain.
- L'autorisation est expirée ou révoquée.
- Le responsable demande l'arrêt.

## 8. Modèle de constat

```text
ID:
Titre:
Statut:
Actif:
Sévérité:
Date:
Description:
Conditions de reproduction:
Impact:
Preuve:
Recommandation:
Responsable:
Échéance:
Résultat du retest:
```

## 9. Modèle d'autorisation

```text
Organisation:
Propriétaire des actifs:
Responsable autorisant:
Équipe d'évaluation:
Objectif:
Environnements:
Périmètre inclus:
Périmètre exclu:
Date de début:
Date de fin:
Tests autorisés:
Tests interdits:
Limites:
Contact d'urgence:
Procédure d'arrêt:
Validation:
```

## 10. Référentiels

S'appuyer notamment sur :

- OWASP ASVS.
- OWASP Web Security Testing Guide.
- OWASP API Security Top 10.
- NIST Cybersecurity Framework.
- MITRE ATT&CK.
- MITRE D3FEND.
- CIS Benchmarks.
- PTES.
- OSSTMM.

La référence à ces standards ne signifie pas automatiquement que le système est conforme.

## 11. Critères de clôture

Une évaluation est terminée lorsque :

- Le périmètre est documenté.
- Les constats sont classés.
- Les preuves sont protégées.
- Les recommandations sont attribuées.
- Les risques résiduels sont communiqués.
- Les retests sont réalisés ou planifiés.
- Les données temporaires sont traitées conformément aux règles de conservation.

**Règle finale :** aucune fonctionnalité Red Team ne doit permettre un accès non autorisé à un système tiers.
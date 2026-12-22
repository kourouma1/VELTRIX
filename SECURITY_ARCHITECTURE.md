# SECURITY_ARCHITECTURE.md

# VELTRIX OSINT — Security Architecture

**Version :** 1.0.0  
**Statut :** Architecture de référence  
**Environnement :** Web, CLI, Core Engine, Workers et Plugins

## 1. Objectif

Définir les principes, mécanismes et contrôles de sécurité applicables à VELTRIX OSINT.

Le framework doit fonctionner selon une approche Secure by Design et Secure by Default. La collecte passive de renseignements publics et autorisés constitue le mode opérationnel par défaut.

Toute opération active doit nécessiter une autorisation explicite et un périmètre documenté.

## 2. Principes fondamentaux

- Secure by Design : intégrer la sécurité dès la conception.
- Least Privilege : limiter les privilèges au strict nécessaire.
- Defense in Depth : appliquer plusieurs couches de protection.
- Zero Trust : ne jamais faire confiance automatiquement à un composant.
- Data Minimization : collecter uniquement les données nécessaires.
- Accountability : conserver une traçabilité des opérations.
- Fail Secure : refuser une opération lorsque les conditions de sécurité ne sont pas réunies.

## 3. Modèle de menace

### 3.1 Actifs sensibles

- Comptes utilisateurs.
- Jetons d'authentification.
- Clés API.
- Investigations.
- Données collectées.
- Observations et relations.
- Preuves numériques.
- Rapports.
- Journaux d'audit.
- Configuration des plugins.

### 3.2 Menaces principales

- Accès non autorisé.
- Élévation de privilèges.
- IDOR / BOLA.
- Server-Side Request Forgery (SSRF).
- Injection SQL.
- Cross-Site Scripting (XSS).
- Fuite de secrets.
- Compromission de plugins.
- Manipulation de preuves.
- Abus des API.
- Déni de service.
- Exposition accidentelle de données personnelles.

### 3.3 Modélisation

Utiliser STRIDE pour analyser les menaces :

- Spoofing
- Tampering
- Repudiation
- Information Disclosure
- Denial of Service
- Elevation of Privilege

Maintenir un registre des risques actualisé.

## 4. Architecture de confiance

L'architecture doit distinguer les composants suivants :

1. Web Interface.
2. CLI Interface.
3. API Gateway.
4. Core Engine.
5. Plugin Manager.
6. OSINT Orchestrator.
7. Background Workers.
8. Database Layer.
9. Evidence Storage.
10. External Sources.

Les interfaces Web et CLI doivent utiliser les mêmes services métier.

Aucune règle de sécurité essentielle ne doit être implémentée uniquement dans le frontend.

## 5. Authentification

Exigences :

- Authentification sécurisée.
- Hachage des mots de passe avec Argon2id.
- Gestion de sessions.
- Expiration et révocation des jetons.
- Rotation des refresh tokens.
- MFA pour les comptes sensibles lorsque disponible.
- Protection contre les tentatives répétées de connexion.
- Stockage sécurisé des secrets.

Ne jamais stocker les mots de passe en clair.

## 6. Autorisation

Implémenter un système RBAC.

Rôles initiaux :

- Administrator
- Analyst
- Viewer

Chaque opération doit vérifier :

- L'identité de l'utilisateur.
- Son rôle.
- Ses permissions.
- Son accès à l'investigation concernée.
- Le périmètre de l'opération.

Ne jamais considérer un identifiant de ressource comme une protection d'accès.

## 7. Protection des collectes réseau

Les collecteurs réseau doivent intégrer :

- Validation des URLs.
- Validation des protocoles.
- Protection SSRF.
- Blocage des adresses IP privées et locales lorsque non autorisées.
- Validation des redirections.
- Protection contre le DNS rebinding.
- Timeouts.
- Limites de taille des réponses.
- Rate limiting.
- Contrôle des destinations réseau.

Ne jamais autoriser une URL utilisateur à accéder directement aux interfaces internes ou aux métadonnées cloud.

## 8. Sécurité des plugins

Les plugins doivent être considérés comme des composants non fiables.

Exigences :

- Permissions déclaratives.
- Isolation de l'exécution.
- Contrôle des dépendances.
- Limitation CPU et mémoire.
- Limitation réseau.
- Timeouts obligatoires.
- Validation des résultats.
- Journalisation des opérations.
- Possibilité de désactivation immédiate.

Un plugin ne doit jamais pouvoir modifier les politiques globales de sécurité.

## 9. Sécurité des fichiers

Pour les fichiers importés :

- Vérifier le type réel du fichier.
- Limiter la taille.
- Générer les noms côté serveur.
- Bloquer les chemins arbitraires.
- Prévenir les attaques Path Traversal.
- Limiter les archives décompressées.
- Analyser les fichiers avec un antivirus lorsque disponible.
- Calculer une empreinte SHA-256.
- Stocker les fichiers hors du répertoire public.
- Contrôler chaque accès aux preuves.

## 10. Protection des données

- Chiffrement TLS en transit.
- Chiffrement des données sensibles au repos lorsque possible.
- Minimisation des données collectées.
- Politique de conservation.
- Suppression contrôlée.
- Protection des exports.
- Masquage des secrets dans les logs.
- Contrôle d'accès aux rapports.

Chaque observation doit conserver sa provenance.

## 11. Sécurité API

Utiliser :

- Validation Pydantic.
- Rate limiting.
- Contrôle d'accès par ressource.
- CORS restrictif.
- Protection CSRF lorsque nécessaire.
- Pagination.
- Limitation de taille des requêtes.
- Gestion centralisée des erreurs.
- En-têtes HTTP de sécurité.

Les erreurs de production ne doivent jamais exposer les traces internes ou les secrets.

## 12. Sécurité de la base de données

- Utiliser SQLAlchemy avec des requêtes paramétrées.
- Limiter les privilèges du compte applicatif.
- Ne pas exposer PostgreSQL publiquement.
- Protéger Redis par réseau privé et authentification.
- Effectuer des sauvegardes sécurisées.
- Tester régulièrement les restaurations.

## 13. Audit et journalisation

Journaliser :

- Connexions.
- Échecs d'authentification.
- Changements de permissions.
- Création d'investigations.
- Collectes exécutées.
- Exports.
- Suppressions.
- Activations de plugins.
- Changements de configuration.

Chaque événement doit comporter :

- Timestamp UTC.
- Utilisateur.
- Action.
- Ressource.
- Résultat.
- Correlation ID.

Ne jamais enregistrer de mots de passe ou de jetons en clair.

## 14. Sécurité de production

Configuration obligatoire :

- DEBUG=false.
- Secrets externalisés.
- HTTPS activé.
- Services internes non exposés.
- Conteneurs non privilégiés.
- Dépendances verrouillées.
- Images Docker minimales.
- Sauvegardes protégées.
- Surveillance des ressources.
- Procédure de restauration.

## 15. Outils de vérification

Outils recommandés :

- Bandit.
- Semgrep.
- Ruff.
- Mypy.
- Pytest.
- pip-audit.
- Trivy.
- OWASP ZAP dans un environnement autorisé.

## 16. Critères d'acceptation

Une fonctionnalité ne peut être considérée comme terminée que si :

- Les entrées sont validées.
- Les permissions sont contrôlées.
- Les limites de ressources sont définies.
- Les erreurs sont sécurisées.
- Les événements importants sont audités.
- Les tests de sécurité sont exécutés.
- La documentation est disponible.

**Règle finale :** en cas de doute sur une autorisation, une destination réseau ou une donnée sensible, le système doit refuser l'opération jusqu'à validation.
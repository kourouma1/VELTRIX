# Plan d'amélioration de la CLI VELTRIX OSINT

Ce plan prend la suite de la version 0.17.0. Il a trois buts :

- couvrir beaucoup plus de sources ;
- rendre les algorithmes de détection et de corrélation plus robustes ;
- mieux organiser le code.

Chaque lot reste petit, testé et documenté. Il est livré en suivant les règles de `CLAUDE.md` : passif par défaut,
aucun résultat inventé, minimisation des données personnelles et source de chaque fait.

Les lots ne sont cochés qu'une fois livrés, testés et poussés.

## Lot 18 — Pseudonymes à grande échelle, à la manière de Sherlock ✅ (0.18.0)

Objectif : chercher un pseudonyme sur environ 400 sites, au lieu de 10 aujourd'hui.

- **Liste des sites** : reprise du fichier `data.json` du projet Sherlock (licence MIT, avec son avis de copyright).
  - La version est figée, et son empreinte est vérifiée au chargement.
  - Le fichier est traité comme une donnée non fiable : chaque règle est validée, et une règle invalide est
    écartée et comptée.
  - Seules les adresses HTTPS sont gardées.
  - Un script de mise à jour réservé au mainteneur télécharge la nouvelle version, la valide et montre les
    différences.
- **Détection**, avec les trois méthodes de Sherlock, combinables :
  - code HTTP ;
  - message d'erreur dans la page ;
  - redirection.
  - S'y ajoutent les noms autorisés par chaque site (`regexCheck`), qui évitent des requêtes inutiles.
- **Robustesse** :
  - **contrôle des faux positifs** : un nom inventé au hasard est aussi testé. Un site qui « trouve » aussi ce
    nom inventé est déclaré non fiable, pas « trouvé » ;
  - **détection des pare-feu applicatifs** (pages Cloudflare, captchas, codes 403, 429 et 503) : le résultat est
    alors « incertain », jamais « absent ».
  - Trois issues seulement : trouvé, absent, incertain, chacune avec sa raison.
- **Parallélisme** : vingt requêtes simultanées au plus, sans dépasser une requête par seconde sur un même site.
- **Minimisation** :
  - le contenu des pages n'est jamais gardé, ni dans les observations ni dans les preuves. Seuls restent l'URL, le
    code HTTP, la règle appliquée et l'empreinte de la page reçue ;
  - les sites marqués « adultes » sont exclus par défaut ;
  - les sites déjà couverts par une API officielle (GitHub, GitLab…) ne sont pas interrogés une deuxième fois.
- **Tests** : sur des réponses synthétiques uniquement, jamais sur les vrais sites.

## Lot 19 — Robustesse du réseau et collecte parallèle ✅ (0.19.0)

- L'attente entre deux requêtes vers un même hôte ne bloque plus les autres hôtes.
- **Nouvelles tentatives** pour les requêtes GET : sur les coupures réseau et les codes 429, 502, 503 et 504,
  `network.retries` fois (2 par défaut), avec une attente qui double à chaque essai ou qui suit `Retry-After`
  (au-delà de 20 s, la réponse est gardée telle quelle). Jamais sur un délai dépassé, jamais pour un POST.
- **Budget de temps par plugin** (5 min par défaut, 15 pour `username-sites`) : une fois dépassé, le prochain appel
  réseau du plugin échoue tout de suite, et son exécution est marquée « en échec ».
- **Collecte parallèle entre plugins** (`collect -j`, 4 par défaut) : les cibles d'un même plugin passent l'une
  après l'autre, pour respecter son rythme. L'écriture en base reste dans un seul fil d'exécution.
- **Reprise d'une collecte interrompue** (Ctrl+C) : les exécutions terminées sont gardées et scellées, l'audit
  note « interrupted », et `collect --skip-recent 1h` saute ce qui a déjà réussi.

## Lot 20 — Vulnérabilités

Elles enrichissent les CVE que Shodan InternetDB signale déjà sur une adresse, sans clé :

- le **catalogue CISA KEV** (vulnérabilités exploitées activement), téléchargé entier puis comparé en local ;
- le **score EPSS** de FIRST (probabilité d'exploitation dans les 30 jours) ;
- la **fiche NVD** (description, score CVSS, date) ; une clé NVD facultative accélère les requêtes.

Une CVE signalée par InternetDB est une **vulnérabilité supposée** d'après une bannière, pas une vulnérabilité
vérifiée. Le rapport le dira.

## Lot 21 — Empreintes de fichiers

Pour les fichiers que l'analyste ajoute :

- **CIRCL hashlookup** : le fichier est-il connu comme légitime (NSRL, paquets de distributions) ?
- **MalwareBazaar** (abuse.ch, avec la clé déjà utilisée par URLhaus et ThreatFox) : est-ce un malware connu ?

Seule l'empreinte SHA-256 est envoyée, jamais le fichier. Une empreinte inconnue ne prouve rien.

## Lot 22 — Infrastructure sans clé

- **RIPEstat** : préfixe et ASN d'une adresse, historique de routage, pays de l'enregistrement.
- **Team Cymru** : adresse vers ASN, par DNS.
- **Wayback Machine** : pages archivées d'un domaine (première et dernière capture, nombre, échantillon d'URL).
- **CertSpotter** : certificats émis pour un domaine, en complément de crt.sh quand il est surchargé.

## Lot 23 — Corrélation plus robuste

- Les comptes d'un même pseudonyme sont regroupés, avec un score explicable :
  - sites qui confirment par une API ou par une règle fiable ;
  - liens déclarés entre comptes ;
  - homonymes probables (pseudonyme très courant ou très court).
- La confiance d'une relation inférée est pondérée par le nombre de sources indépendantes qui la soutiennent.
- Une entité peut être fusionnée ou séparée à la main par l'analyste, et ce choix est tracé.

## Lot 24 — Organisation du code

Sans changer les commandes ni les sorties :

- `guide.py` (aide) et `i18n_fr.py` (traductions) deviennent des paquets découpés par domaine ;
- une base commune pour les plugins qui lisent une API JSON (erreurs, limites, minimisation des preuves) ;
- chaque source déclare dans une fiche lisible ce qu'elle reçoit, ce qu'elle renvoie et sa licence. La fiche est
  affichée par `plugins show`, reprise dans les rapports et sur le site.

## Hors du plan, par choix

- La collecte de publications sur les réseaux sociaux : ce serait de la surveillance.
- Le test d'existence d'un compte par les formulaires de connexion ou de réinitialisation de mot de passe
  (méthode « holehe ») : c'est une interaction active avec des services tiers, au nom d'une personne.
- Le scan de ports, la force brute et l'exploitation.
- Le mode connecté à une API VELTRIX : il faut d'abord un backend (`web/backend` est vide).

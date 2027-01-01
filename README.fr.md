# Central Observability Connector

*[English version](README.md), qui fait référence.*

Intègre un site WordPress à votre supervision centrale quand vous ne pouvez pas installer d'agent sur son serveur, par exemple en
hébergement mutualisé.

- **L'extension** note la durée de chaque requête, ce qui échoue et ce qui change, dans une table du site, pendant environ 3 jours.
- **`collector/collector.py`**, sur votre machine, vient chercher les mesures en HTTPS. Le site ne se connecte jamais chez vous.
- **La sortie** est un fichier au format [OpenTelemetry](docs/opentelemetry.md), ou de simples lignes JSON avec `--format flat`. Les deux
  sont décrits dans le [format des événements](docs/event-format.md). [Elasticsearch](docs/elasticsearch.md) n'est qu'un exemple de
  destination : voir aussi [Logstash, Vector, Fluent Bit, Grafana Alloy, curl](docs/other-tools.md). Ces pages sont en anglais.

## Installer

Tout se fait dans l'administration de WordPress, avec un compte administrateur : ni ligne de commande, ni FTP.

1. Téléchargez
   **[central-observability-connector.zip](https://github.com/jeremygachet/central-observability-connector/releases/latest/download/central-observability-connector.zip)**
   sans le décompresser. Le bouton vert « Code > Download ZIP » de GitHub donne autre chose, le code source : ne l'installez pas, les mises
   à jour ne marcheraient pas.
2. Dans WordPress, ouvrez la page d'ajout du menu **Extensions**, puis cliquez sur **Téléverser une extension**.
3. Choisissez le fichier zip, installez l'extension, puis activez-la.
4. Ouvrez **Réglages > Observabilité**, ou cliquez sur « Réglages » sous le nom de l'extension dans la liste. L'extension enregistre
   déjà ; cette page montre le nombre d'événements enregistrés.

**Pour mettre à jour,** faites de même avec le nouveau zip et choisissez de remplacer la version actuelle par celle téléversée. Les
réglages et les mesures sont conservés, et une mise à jour n'active jamais une option. Si vous utilisez le collecteur,
[mettez-le à jour en premier](#mettre-à-jour-le-collecteur-en-premier).

Il faut WordPress 6.5 ou plus, PHP 8.1 ou plus en 64 bits, MySQL ou MariaDB, et HTTPS. Le multisite, SQLite et un `wp-content/db.php` qui
remplace la classe de base de données ne sont pas pris en charge : l'extension refuse alors de démarrer et dit pourquoi.

## Ce qui est enregistré, et ce qui ne l'est pas

**Pour chaque requête traitée par PHP :** type de page, méthode, code de réponse, durée, nombre de requêtes SQL, mémoire. Puis, seulement
s'il y a quelque chose à dire :

- **Les pannes :** erreurs fatales de PHP (type, classe, fichier, ligne, et les fichiers et lignes qui y ont mené), tâches planifiées qui
  échouent, nombre d'e-mails que WordPress n'a pas pu envoyer.
- **Les lenteurs :** appels du site vers d'autres serveurs : combien, combien de temps, combien ont échoué, et le nom du serveur quand un
  appel échoue ou dure une seconde ou plus.
- **La sécurité :** nombre de connexions ratées, catégorie d'une attaque reconnue.

**Quand le site change :** extension ou thème installé, mis à jour, activé, désactivé ou supprimé, WordPress mis à jour, éditeur de
fichiers utilisé, nouvel administrateur. Jamais qui l'a fait.

**Au plus une fois par heure, quand le collecteur relève les mesures :** versions, nom du thème, et compteurs : extensions, mises à jour en
attente, administrateurs, tâches planifiées en retard.

**Jamais enregistré ni transmis :** adresse de la page, paramètres, slug, mots cherchés, adresse IP, navigateur, page d'origine, cookies,
nom d'utilisateur, e-mail, jeton, contenu envoyé. L'adresse de la page et le nom du navigateur sont comparés en mémoire à des descriptions
d'attaques, puis oubliés : seule reste la catégorie de l'attaque. L'adresse IP n'est comparée qu'à une liste d'adresses malveillantes, et
seulement si vous activez cette liste : il reste le mot `malicious` ou `suspicious`, pas l'adresse. Rien n'est bloqué. Le texte des messages
d'erreur n'est pas enregistré non plus, sauf si vous activez son option.

**Par défaut, aucun champ n'est prévu pour une donnée personnelle.** Mais deux choses peuvent encore dire quelque chose d'une personne, même
si toutes les options sont désactivées :

- la date de chaque requête vers la page de connexion ou l'administration, et de chaque modification du site, quand une seule personne
  gère le site ;
- un nom technique qui contient le nom d'une personne : serveur appelé, chemin REST, thème, extension, fichier, tâche planifiée. Voyez
  [Les noms qui peuvent apparaître](#les-noms-qui-peuvent-apparaître).

Deux des options ci-dessous peuvent en ajouter : les messages d'erreur et les connexions des administrateurs.

### Trois options, toutes désactivées

Elles sont dans Réglages > Observabilité. Elles sont désactivées après une installation, et une mise à jour ne les active jamais.

| Option | Ce qu'elle ajoute | À savoir |
|---|---|---|
| Compter les avertissements PHP | Nombre d'avertissements de chaque requête, fichier et ligne du premier | Ajoute une petite fonction autour de tout le site. Ne compte rien si une autre extension gère déjà les erreurs de PHP |
| Enregistrer le texte des messages d'erreur | Texte des erreurs fatales, du premier e-mail en échec et, si vous les comptez, du premier avertissement. 300 caractères au plus | **Peut contenir des données personnelles**, voir ci-dessous |
| Enregistrer les connexions des administrateurs | Date et heure de chaque connexion d'un administrateur, sans son nom. Si vous utilisez la liste d'adresses malveillantes, aussi la présence ou non de l'adresse dans cette liste | S'il n'y a qu'un administrateur, cela montre quand cette personne travaille |

La même page a deux autres cases, qui concernent les attaques :

| Case | Au départ | À savoir |
|---|---|---|
| Reconnaître les attaques connues dans l'adresse demandée | **activée** | Aucun service extérieur n'est contacté. Seule la catégorie de l'attaque est enregistrée |
| Comparer l'adresse IP des visiteurs à une liste publique d'adresses malveillantes | désactivée | Une fois par jour, votre serveur télécharge la liste depuis GitHub, qui voit l'adresse IP de votre serveur. Les adresses de vos visiteurs ne sont pas envoyées |

### Ce que le masquage des messages fait, et ne fait pas

Avant d'enregistrer un message, l'extension remplace ceci par des mots comme `{email}` ou `{request}` :

- adresses e-mail et IP, liens, chemins de fichiers, texte entre guillemets, longs codes, nombres de quatre chiffres ou plus ;
- ce que le visiteur a envoyé dans l'adresse, un formulaire ou des cookies, le nom des fichiers envoyés, et le nom du compte connecté.

S'il y a trop de choses à comparer, par exemple un très gros formulaire, elle n'enregistre aucun message. Le collecteur vérifie ensuite une
deuxième fois, et retire un message qui contient encore un e-mail, un lien ou une adresse IPv4.

**Ce n'est pas une garantie.** Un message peut encore contenir :

- un nom ou une adresse postale lus dans votre base : « Client Dupont introuvable » ;
- ce que contient un fichier envoyé, car seul le nom du fichier est comparé : « Ligne 2 : Dupont, Paris refusée » ;
- le nom d'un champ de formulaire, car seule sa valeur est comparée ;
- une valeur que le code du site a transformée, comme un nom écrit à l'envers ;
- un nombre d'un à trois chiffres, comme un âge ;
- un nom de fichier avec des espaces, ou un nom de serveur, hors des guillemets.

N'activez cette option que si votre politique de confidentialité le permet. WordPress propose un texte à adapter dans
Réglages > Confidentialité > Guide de politique.

### Les noms qui peuvent apparaître

Quelques noms choisis par vous ou vos développeurs peuvent apparaître :

- le nom technique d'un type de contenu (`page:book`) ;
- l'espace de noms des routes REST d'une extension (`rest:/shop/v3/{...}`). La suite du chemin est masquée. **Un chemin ajouté par une
  extension sous une route de WordPress, comme `/wp/v2/posts/dupont`, ne se distingue pas de WordPress et peut être enregistré en entier** ;
- le nom du dossier de votre thème, et celui d'une extension ou d'un thème installé, mis à jour, activé, désactivé, supprimé ou
  modifié dans WordPress ;
- le nom d'une tâche planifiée qui a échoué, comme `boutique_envoyer_rappels`. Ce qui ressemble à un identifiant est masqué ;
- le nom d'un serveur que votre site appelle, comme `api.example.com`. Un nom que le visiteur vient d'envoyer est masqué,
  mais pas un nom construit à partir de ce qu'il a envoyé : `dupont.com` après « Dupont » est enregistré. S'il a envoyé `example.com`,
  `api.example.com` est masqué, mais pas `v2.api.example.com` ;
- après une erreur, la classe de l'exception et le fichier de l'extension ou du thème, comme `plugins/boutique-dupont/panier.php`.
  Un fichier placé dans un dossier `cache`, `tmp` ou `uploads` est noté `other`.

## Relier votre supervision

Cette partie se passe sur la machine de supervision, pas sur le site. Le collecteur demande Python 3.12 ou plus, sous Linux ou macOS :
prenez [`collector/collector.py`](collector/collector.py) dans ce dépôt.

1. Créez le jeton. Il reste sur cette machine ; la commande affiche son **empreinte** :

   ```sh
   python3 collector.py --new-token exemple.token
   ```

2. Dans WordPress, dans Réglages > Observabilité, collez l'empreinte et enregistrez.
3. Lancez le collecteur, qui relève les mesures chaque minute :

   ```sh
   python3 collector.py --url https://example.com --site example.com \
     --token exemple.token --state exemple.state --output exemple.jsonl
   ```

4. Faites lire `exemple.jsonl` par votre supervision : avec un [OpenTelemetry Collector](docs/opentelemetry.md), ou avec
   [un autre outil](docs/other-tools.md). La plupart des outils qui ne sont pas faits pour OpenTelemetry demandent `--format flat`.

Prévoyez une relance automatique : le collecteur réessaie si le site ne répond pas, mais s'arrête si le disque est plein. Il reprend ensuite
où il en était. Donnez à chaque site ses propres fichiers d'état et de sortie. Les options du collecteur et de l'extension sont décrites
dans le [README anglais](README.md#collector-options).

À 50 Mo, le fichier de sortie est renommé `exemple.jsonl.1` et remplace le précédent : **un seul ancien fichier est gardé**. Si votre
supervision ne l'a pas lu avant le renommage suivant, ses événements sont perdus.

Pour couper l'accès, utilisez le bouton « Couper l'accès » dans Réglages > Observabilité : plus personne ne peut alors relever les mesures.
Pour changer de jeton, refaites les étapes 1 et 2 avec un nouveau fichier, puis relancez le collecteur avec ce fichier.

### Mettre à jour le collecteur en premier

**Quand une nouvelle version sort, mettez à jour le collecteur, puis l'extension.** Un ancien collecteur ne connaît pas les nouveaux
événements : il les jette, et ils sont perdus. L'inverse est sans risque : un nouveau collecteur comprend une ancienne extension.

De la 0.1.0 à la 0.2.0 :

1. Arrêtez le collecteur et remplacez `collector.py`.
2. La sortie est maintenant au format OpenTelemetry. **Pour ne rien changer dans votre supervision, ajoutez `--format flat`** à la
   commande. Pour utiliser OpenTelemetry, donnez plutôt un nouveau nom de fichier à `--output`. Gardez le même `--state` : rien n'est perdu
   ni répété. Le collecteur refuse de mélanger les deux formats dans un fichier, et le dit.
3. Lancez le collecteur, puis mettez à jour l'extension.

### HTTPS derrière un relais

Si un relais (CDN, répartiteur) reçoit le HTTPS et parle en HTTP au site, le relevé obtient un 404 : voyez
[HTTPS behind a proxy](README.md#https-behind-a-proxy).

## À savoir

- **Ce que le serveur web sert sans PHP n'est pas vu :** pages en cache, images, fichiers. Avec un cache de pages, la plupart des visites
  manquent donc.
- `threat` est un indice, pas une preuve. Seuls les 4 096 premiers caractères de l'adresse et le nom du navigateur sont examinés.
- **Ce qui change sans passer par WordPress n'est pas vu :** fichiers modifiés par FTP ou par un pirate, écritures directes dans la base. Qui
  contrôle le site peut aussi désactiver l'extension : prévoyez une alerte quand plus aucun événement n'arrive.
- La liste d'adresses malveillantes est **désactivée par défaut**. Une fois la case cochée, votre serveur contacte GitHub une fois par
  jour. GitHub voit l'adresse IP du serveur, pas celles des visiteurs.
- Un site piraté peut envoyer jusqu'à 100 000 événements par relevé, sans limite quotidienne : prévoyez un quota ou une alerte dans votre
  outil de supervision.
- Les mesures sont effacées **au premier ménage après 3 jours** : à chaque relevé, chaque jour par WP-Cron, et après une écriture sur cent.
  Sans visite, relevé ni WP-Cron, elles restent plus longtemps.
- Désactiver l'extension vide la table. Si une sauvegarde la verrouille plus de cinq secondes, un message le dit, et les mesures restent
  jusqu'à la réactivation ou la suppression de l'extension.

Les autres limites sont dans le [README anglais](README.md#limits). Pour signaler une faille : [SECURITY.md](SECURITY.md).

Licence : [GPL-2.0-or-later](LICENSE). Elasticsearch est une marque d'Elasticsearch B.V. Ce projet n'est ni affilié à Elastic, ni approuvé
par cette société ou par les autres projets cités.

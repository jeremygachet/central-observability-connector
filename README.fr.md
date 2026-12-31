# Central Observability Connector

*[English version](README.md), qui fait référence.*

Intègre un site WordPress à votre supervision centrale quand vous ne pouvez pas installer d'agent sur son serveur, par exemple en
hébergement mutualisé.

- **L'extension** mesure chaque requête et garde le résultat dans une table du site, environ 3 jours.
- **`collector/collector.py`**, sur votre machine, vient chercher les mesures en HTTPS. Le site ne se connecte jamais chez vous.
- **La sortie** est du JSON par lignes ([format](docs/event-format.md), en anglais), lisible par tout outil.
  [Elasticsearch](docs/elasticsearch.md) n'est qu'un exemple : voir aussi
  [Logstash, Vector, Fluent Bit, Grafana Alloy, curl](docs/other-tools.md) (en anglais), avec ou sans le collecteur.

## Ce qui est enregistré, et ce qui ne l'est pas

Enregistré : type de page, méthode, code de réponse, durée, requêtes SQL, mémoire, erreurs fatales de PHP (type, classe, fichier, ligne),
nombre de connexions ratées, catégorie d'une attaque reconnue et, une fois par heure, versions et compteurs du site.

**Jamais enregistré ni transmis :** adresse de la page, paramètres, slug, mots cherchés, adresse IP, navigateur, page d'origine, cookies,
nom d'utilisateur, e-mail, jeton, contenu envoyé, texte des messages d'erreur. L'adresse de la page, l'adresse IP et le navigateur sont
comparés en mémoire, puis oubliés : seuls restent une catégorie ou le mot `malicious` ou `suspicious`. Rien n'est bloqué.

Quelques noms choisis par vous ou vos développeurs peuvent apparaître :

- le nom technique d'un type de contenu (`page:book`) ;
- l'espace de noms des routes REST d'une extension (`rest:/shop/v3/{...}`). La suite du chemin est masquée. **Un chemin ajouté par une
  extension sous une route de WordPress, comme `/wp/v2/posts/dupont`, ne se distingue pas de WordPress et peut être enregistré en entier** ;
- le nom du dossier de votre thème ;
- après une erreur fatale, la classe de l'exception et le fichier de l'extension ou du thème, comme `plugins/boutique-dupont/panier.php`.
  Un fichier placé dans un dossier `cache`, `tmp` ou `uploads` est noté `other`.

## Installer

Tout se fait dans l'administration de WordPress, avec un compte administrateur : ni ligne de commande, ni FTP.

1. Téléchargez **[central-observability-connector.zip](https://github.com/jeremygachet/central-observability-connector/releases/latest/download/central-observability-connector.zip)**
   sans le décompresser. Le bouton vert « Code > Download ZIP » de GitHub donne autre chose, le code source : ne l'installez pas,
   les mises à jour ne marcheraient pas.
2. Dans WordPress, ouvrez la page d'ajout du menu **Extensions**, puis cliquez sur **Téléverser une extension**.
3. Choisissez le fichier zip, installez l'extension, puis activez-la.
4. Ouvrez **Réglages > Observabilité**, ou cliquez sur « Réglages » sous le nom de l'extension dans la liste. L'extension enregistre
   déjà ; cette page montre le nombre d'événements enregistrés.

**Pour mettre à jour,** faites de même avec le nouveau zip et choisissez de remplacer la version actuelle par celle téléversée. Les
réglages et les mesures sont conservés.

Il faut WordPress 6.5 ou plus, PHP 8.1 ou plus en 64 bits, MySQL ou MariaDB, et HTTPS. Le multisite, SQLite et un `wp-content/db.php` qui
remplace la classe de base de données ne sont pas pris en charge : l'extension refuse alors de démarrer et dit pourquoi.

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
     --token exemple.token --state exemple.state --output exemple.ndjson
   ```

Prévoyez une relance automatique : le collecteur réessaie si le site ne répond pas, mais s'arrête si le disque est plein. Il reprend
ensuite où il en était. Donnez à chaque site ses propres fichiers d'état et de sortie. Les options du collecteur et de l'extension sont décrites dans le [README anglais](README.md#collector-options).

Si un relais (CDN, répartiteur) reçoit le HTTPS et parle en HTTP au site, le relevé obtient un 404 : voyez
[HTTPS behind a proxy](README.md#https-behind-a-proxy).

## À savoir

- **Ce que le serveur web sert sans PHP n'est pas vu :** pages en cache, images, fichiers. Avec un cache de pages, la plupart des visites
  manquent donc.
- `threat` est un indice, pas une preuve. Seuls les 4 096 premiers caractères de l'adresse et le nom du navigateur sont examinés.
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

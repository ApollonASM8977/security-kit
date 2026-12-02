# Guide du security-kit (en français)

Ce kit vérifie la sécurité et la qualité de tes projets, de tes sites en ligne et de tes apps mobiles, avec une seule commande : `kit.py`. Il tourne aussi tout seul sur GitHub, à chaque push et chaque lundi.

Il ne fait que **lire**. Il ne modifie rien, n'envoie aucun formulaire, ne contrôle que les adresses que tu lui donnes, et n'affiche jamais la valeur d'un secret.

---

## 1. Installer (une fois par ordinateur)

Ce qu'il faut :

| Outil | Obligatoire ? | Pour quoi |
|---|---|---|
| Python 3.9 ou plus récent | oui | faire tourner `kit.py` |
| Git | oui | lire l'historique des projets |
| Node.js et Chrome | seulement pour `--lighthouse` | les scores de vitesse et d'accessibilité |

Le reste (gitleaks, OSV-Scanner) se télécharge tout seul la première fois, dans le dossier `.security-kit` de ton compte. Chaque fichier est vérifié avant de servir : si son empreinte n'est pas la bonne, il est rejeté et rien ne tourne.

Pour aussi analyser le code avec Semgrep (environ 400 Mo, une seule fois) :

```powershell
python "D:\My Project\Personnel\security-kit\kit.py" setup --semgrep
```

**Raccourci conseillé.** Ajoute ceci à ton profil PowerShell. Ouvre-le avec `notepad $PROFILE`, colle la ligne, enregistre, puis rouvre PowerShell :

```powershell
function kit { python "D:\My Project\Personnel\security-kit\kit.py" @args }
```

Ensuite, `kit` remplace `python "…\kit.py"` partout. Sur Mac, ajoute à `~/.zshrc` une ligne `alias kit='python3 ~/chemin/vers/security-kit/kit.py'`.

Les exemples ci-dessous utilisent ce raccourci `kit`.

---

## 2. Les quatre usages

### Un site en ligne

```powershell
kit web https://ton-site.com
```

Avec les scores Lighthouse (vitesse sur mobile, accessibilité, contraste, SEO ; une à deux minutes de plus) :

```powershell
kit web https://ton-site.com --lighthouse
```

Il vérifie notamment :
- HTTPS, HSTS et l'expiration du certificat ;
- les en-têtes de sécurité (CSP, clickjacking…) et les cookies ;
- les fichiers oubliés en ligne (`.env`, `.git`…) ;
- **les clés secrètes visibles dans le JavaScript du site** ;
- robots.txt, sitemap, vraie page 404, icônes, liens et images cassés, poids des images ;
- liens vers la politique de confidentialité et les mentions légales, traceurs sans bandeau cookies, mesure d'audience, security.txt.

Avec `--lighthouse`, Lighthouse complète aussi les points 5 (cookies tiers), 8 (texte alternatif), 9 (livraison des images) et 12 (taille des boutons sur téléphone) de la checklist 1.

Le rapport contient un tableau **Checklist 1**, avec les 19 points de ta checklist « site prêt à livrer » :
- ✅ OK
- ⚠️ À corriger
- ❔ À vérifier à la main (ce qu'une machine ne peut pas juger)
- ➖ Non mesuré (par exemple Lighthouse non lancé)

Plusieurs sites d'un coup : `kit web https://site1.com https://site2.com`.

Un site gratuit sur Render qui « dort » met jusqu'à une minute à se réveiller : le kit l'attend jusqu'à 2 minutes.

### Un projet (le code)

```powershell
kit "D:\My Project\Personnel\mon-projet"
```

Il cherche :
- les secrets dans **tout l'historique git** ;
- les dépendances qui ont une faille connue ;
- les erreurs dangereuses dans le code (avec Semgrep, s'il est installé) ;
- les failles des workflows GitHub Actions : actions non épinglées, droits trop larges, `pull_request_target`, texte d'une PR collé dans un script, secret affiché ;
- la configuration de l'app mobile, si le projet en contient une.

Il ajoute aussi un tableau **Checklist 2**, avec les 7 points de ta checklist « sécurité avant livraison » : secrets, propriétaire de chaque ressource, règles d'accès à la base (RLS), schéma strict, paiements, limites de débit, test « A contre B ». Seul le point 1 peut être ✅, parce que gitleaks le prouve. Les points 2 à 7 ne se prouvent que par des tests :
- le kit les marque ⚠️ s'il voit un trou, par exemple un identifiant d'utilisateur lu dans la requête, `$guarded = []`, une table sans RLS, un webhook Stripe sans signature ou un prix venu du navigateur ;
- ❔ s'il voit seulement un indice ;
- ➖ si le projet n'a ni serveur ni base de données.

### Une app mobile seule

```powershell
kit mobile "D:\My Project\Personnel\mon-app"
```

- **Android** : app débogable, sauvegarde des données, HTTP non chiffré, certificats d'utilisateur acceptés, composants ouverts aux autres apps, permissions sensibles, version publiée signée avec la clé de debug, obfuscation R8.
- **iOS** : HTTP autorisé (App Transport Security).
- **Capacitor** : inspection de la vue web, serveur de développement oublié.
- **Fichiers de signature** versionnés par erreur.

### Tout d'un coup : un projet avec son site

Mets un fichier `.security-kit.json` à la racine du projet (voir la partie 4), puis lance simplement :

```powershell
kit "D:\My Project\Personnel\mon-projet"
```

Le kit vérifie alors le code, l'app s'il y en a une, et les sites listés dans le fichier.

---

## 3. Lire le rapport

Le rapport s'affiche à l'écran et il est enregistré dans `C:\Users\<toi>\.security-kit\reports\`, en dehors de tes projets. Comme ça, le détail d'une faille n'est jamais commité par erreur dans un dépôt public.

**Version à lire dans le navigateur** : chaque rapport existe aussi en page HTML (couleurs par gravité, tableaux des checklists). Ajoute `--open` pour qu'elle s'ouvre toute seule :

```powershell
kit web https://ton-site.com --lighthouse --open
```

Il contient, dans l'ordre :

1. **Le nombre de constats par gravité** :
   - **critique** : à traiter tout de suite (un secret exposé, par exemple) ;
   - **haute** : à corriger avant toute mise en ligne ;
   - **moyenne** : à corriger bientôt ;
   - **basse** : amélioration conseillée ;
   - **info** : à savoir.
2. **Depuis le dernier rapport** : ce qui est nouveau et ce qui a été corrigé depuis ton passage précédent sur la même cible.
3. **Les outils** utilisés et leur état. Un `ERREUR` veut dire que cette partie n'a pas pu tourner.
4. **La checklist 1** de chaque site.
5. **Les constats**, du plus grave au moins grave : où, et **que faire**.
6. **Les constats écartés**, avec leur raison.
7. **Les contrôles réussis**.

Le code de sortie, utile dans un script :
- **0** : rien au niveau demandé (par défaut, `haute` et plus grave) ;
- **1** : il y a des constats ;
- **2** : un outil n'a pas pu tourner.

`--fail-on moyenne` rend le contrôle plus strict, `--fail-on never` ne le fait jamais échouer.

---

## 4. Que faire d'un constat

1. **Corriger**, puis relancer la même commande. Le rapport dira « corrigé ».
2. **Si c'est un faux positif, le prouver**, puis l'écarter avec sa raison dans `.security-kit.json`. **Jamais pour un vrai secret** : un secret exposé se révoque et se remplace, puis se retire de l'historique.

Exemple de `.security-kit.json`, à mettre à la racine du projet et à commiter (il ne contient rien de secret) :

```json
{
  "urls": ["https://mon-site.com"],
  "ignore": {
    "web.robots-blocks-all": "site de démonstration, il ne doit pas être indexé",
    "code.detected-bcrypt-hash": "empreintes du mot de passe de démo documenté dans le README"
  }
}
```

- `urls` : les sites du projet, contrôlés par `kit <dossier>`. Seulement des adresses publiques : une adresse du réseau local est refusée. Pour un site local, utilise `--url http://localhost:3000`. Ajoute `--lighthouse` à la commande pour avoir les scores.
- `ignore` : le nom du contrôle (entre parenthèses dans le rapport, par exemple `web.robots-blocks-all`), associé à **une raison obligatoire**. Une étoile à la fin écarte un groupe (`mobile.exported-*`), à utiliser avec prudence.
- **Un secret ne peut pas être écarté** : le fichier est refusé s'il essaie. Seule exception, une clé Google (`web.js-secret.google`) que tu as limitée à ton site et à ses API dans Google Cloud.
- Le fichier peut être enregistré par le Bloc-notes ou par PowerShell, peu importe l'encodage.

Les constats écartés restent visibles dans le rapport, avec leur raison.

---

## 5. L'automatique (tu n'as rien à faire)

- **À chaque push** sur `stg` ou `main`, chaque projet lance le scan commun : secrets, dépendances, code, et app mobile depuis la version 1.1.0. Le résultat est dans l'onglet **Actions** du dépôt sur GitHub, avec un résumé. Le scan échoue (rouge) s'il trouve un secret.
- **Chaque lundi**, ton dépôt privé `agents-rules` contrôle tes sites en ligne (fichier `.github/workflows/sites.yml`, avec Lighthouse). Si un site a un constat de niveau `haute` ou ne répond plus, le contrôle passe au rouge et **GitHub t'envoie un e-mail**. Le détail est dans le résumé du passage et dans le fichier joint `website-report`.
- **Nouveau site en ligne** : ajoute son adresse dans la liste `urls:` de `sites.yml` le jour même.
- **Lancer le contrôle des sites tout de suite** : onglet Actions de `agents-rules`, « Live sites », « Run workflow ». Ou :

```powershell
gh workflow run sites.yml -R ApollonASM8977/agents-rules
```

Dans un dépôt **public**, le kit ne publie que des nombres, jamais la liste des failles d'un site (elle aiderait un attaquant). Le détail se voit sur ton PC, avec `kit web`.

---

## 6. Ajouter le scan automatique à un nouveau projet

Copie le fichier `.github/workflows/security.yml` d'un projet existant (le modèle est aussi dans le README du kit), avec le numéro de version le plus récent. Pousse sur `stg` : le premier scan démarre tout seul.

---

## 7. Règles à respecter

- **Seulement tes sites**, ou ceux qu'on t'a autorisé à tester. Même s'il ne fait que lire, il ne se lance jamais sur le site de quelqu'un d'autre.
- Ne commite jamais un rapport détaillé dans un dépôt public. Par défaut, ils restent sur ton PC.
- Un secret trouvé, même dans un vieux commit : le révoquer, le remplacer, puis nettoyer l'historique.

---

## 8. Problèmes fréquents

| Message | Ce qu'il veut dire | Que faire |
|---|---|---|
| `SHA-256 inattendu … fichier rejeté` | un outil téléchargé ne correspond pas à la version vérifiée | ne rien forcer ; relancer plus tard. Si ça persiste, le signaler : c'est peut-être une attaque |
| `semgrep : non installé` | Semgrep n'est pas installé | `kit setup --semgrep` (facultatif) |
| `lighthouse : non lancé` ou `ERREUR` | Node.js ou Chrome absent, ou site trop lent | installer Node.js et Chrome, ou relancer |
| `Certificat vu à travers l'antivirus` | l'antivirus (Norton…) intercepte le HTTPS de ce PC | normal ici ; le contrôle du lundi sur GitHub donne la vraie date d'expiration |
| `Le site dormait` | hébergement gratuit qui se met en veille | rien à faire |
| `plafond de requêtes atteint` | très gros site, au-delà de 600 requêtes | `--max-pages 10` |
| code de sortie 2 | une partie n'a pas pu tourner | lire la ligne `ERREUR` dans « Outils » |

---

## 9. Mettre à jour le kit

Le dossier du kit se met à jour avec le reste quand tu lances `sync-all` (ou `git pull` dans le dossier). Les projets utilisent une version figée du scan automatique ; Dependabot propose les nouvelles versions. Pour connaître la version : `kit --version`, ou en haut de chaque rapport.

Pour voir toutes les options :

```powershell
kit --help
```

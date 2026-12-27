# Serveur VPN WireGuard relié à Active Directory

Ce kit installe sur Debian 13 un serveur VPN pour les PC Windows d'un domaine Active Directory.

- Chaque ordinateur actif du domaine, dans les OU choisies, obtient automatiquement son accès VPN.
- Le poste récupère sa configuration tout seul, en s'authentifiant avec son compte d'ordinateur (Kerberos). Aucun mot de passe ni fichier à distribuer.
- Le VPN se monte quand le poste est à l'extérieur et se retire quand il est sur site.
- Les clés des postes changent tous les mois. Dès qu'un poste a reçu la nouvelle, toutes les précédentes sont supprimées du serveur.
- Chaque poste crée lui-même sa clé privée et la garde. Le serveur ne connaît que la clé publique : une copie volée du serveur ne contient la clé privée d'aucun poste.
- Un poste désactivé, supprimé ou sorti des OU choisies perd son accès en 10 minutes environ.
- Une page web, réservée à un groupe AD, montre les postes connectés, le trafic et l'historique. Son onglet **Gestion** permet de créer et supprimer les accès du matériel hors domaine.

## À savoir avant de commencer

**La révocation est immédiate et sans garde-fou.** Déplacer une OU ou désactiver des comptes en masse coupe les accès correspondants à la synchronisation suivante. C'est voulu : un poste volé doit être coupé vite. Si l'AD est injoignable ou répond par une erreur, rien n'est modifié.

**Le VPN est celui de l'ordinateur, pas de l'utilisateur.** Il se monte avant l'ouverture de session, sans mot de passe ni second facteur. Un portable volé garde donc son accès tant que son compte n'est pas désactivé dans l'AD. Chiffrer les disques (BitLocker) est vivement conseillé.

**Le groupe du monitoring donne aussi le droit de gérer le VPN.** Ses membres peuvent créer un accès permanent au réseau interne et changer la clé du serveur. Le réserver aux administrateurs.

**Commencer par un ou deux postes pilotes.** La partie serveur a été essayée de bout en bout sur Debian 13 avec un domaine de test Samba. Les accès fixes, l'onglet Gestion et le dépôt des clés par les postes, ajoutés ensuite, l'ont été avec un AD simulé. Les deux scripts PowerShell reprennent des mécanismes utilisés en production ailleurs, mais n'ont pas encore été exécutés sous cette forme sur un domaine Windows.

## Prérequis

| Élément | Détail |
|---|---|
| Serveur | Debian 13 neuf, machine virtuelle ou physique, adresse IP **fixe**, accès root. 2 Go de mémoire et 20 Go de disque suffisent. |
| DNS du serveur | `/etc/resolv.conf` pointe vers les serveurs DNS du domaine. |
| Heure | Synchronisée. Kerberos refuse plus de 5 minutes d'écart. |
| Contrôleurs de domaine | Accessibles en LDAPS (port 636), donc avec un certificat : voir « Certificats ». |
| Autorité de certification | Intégrée au domaine (rôle AD CS) : voir « Certificats ». |
| Droits | Un compte administrateur du domaine, pour une seule étape. |
| Internet | Une IP publique fixe (ou un nom DNS public) et la possibilité de rediriger un port UDP. |
| Postes | Windows 10 ou 11, membres du domaine. |

À avoir sous la main : la liste de vos réseaux internes, l'adresse de sortie Internet de **chacun** de vos sites (secours 4G compris), et les OU contenant les PC à équiper.

## Installation

Copier l'archive sur le serveur, puis en root :

```
apt install tmux
tmux
tar -xzf wireguard-ad-kit-1.0.tar.gz
cd wireguard-ad-kit
./install.sh
```

Le script pose ses questions une par une et propose une valeur quand il peut la trouver. Il peut être interrompu : relancé, il reprend les réponses déjà données. Aucun service n'est modifié avant le récapitulatif de l'étape 7. Seuls les paquets et `/etc/krb5.conf` sont installés plus tôt (l'ancien fichier est gardé sous `/etc/krb5.conf.avant-wireguard`).

### L'étape sur le contrôleur de domaine

À l'étape 4, le script prépare un dossier contenant `Preparer-AD.ps1` et une demande de certificat, puis affiche les commandes à lancer sur un contrôleur de domaine. `Preparer-AD.ps1` :

1. crée l'enregistrement DNS du serveur ;
2. crée le compte de service (`svc-wgweb` par défaut), sans droit particulier. Il s'arrête si ce compte sert déjà à un autre serveur ;
3. exporte sa clé Kerberos (`wgweb.keytab`) ;
4. fait signer le certificat web par votre autorité ;
5. crée le groupe `WireGuard-Monitoring`, vide : y ajouter les administrateurs du VPN.

Il affiche à la fin la commande `scp` qui renvoie les trois fichiers au serveur. `scp` est présent à partir de Windows Server 2019. Sinon, utiliser WinSCP.

> `wgweb.keytab` équivaut au mot de passe du compte de service. Ne pas l'envoyer par courriel, et l'effacer du contrôleur de domaine après la copie.

> Relancer `Preparer-AD.ps1` et répondre « o » à la question sur le compte existant **invalide le keytab précédent**. Il faut alors renvoyer le nouveau au serveur.

### Le pare-feu

Le pare-feu fourni n'ouvre que le port UDP du VPN à tous, le port 443 aux réseaux internes et SSH aux réseaux que vous indiquez. Après son activation, le script demande d'ouvrir une **nouvelle** connexion SSH. Sans réponse en 90 secondes, il est retiré automatiquement.

Le trafic qui traverse le VPN est réglé à part (`wireguard-ad-reseau`), toujours actif, même si vous refusez ce pare-feu : les clients du VPN ne joignent que les réseaux internes déclarés à l'installation, même si l'un d'eux modifie sa configuration, et pas les autres clients. En mode NAT, ces règles assurent aussi le retour des paquets.

Pour autoriser autre chose (supervision, sauvegarde), créer un fichier dans `/etc/wireguard/pare-feu.d/`, par exemple `supervision.nft` :

```
ip saddr 192.168.1.20 tcp dport 10050 accept
```

puis lancer `systemctl reload wireguard-ad-pare-feu`.

### Sur le routeur

- Routeur Internet : rediriger le port **UDP** choisi vers le serveur. Ne pas rediriger le port TCP 443, le site web est réservé au réseau interne.
- En mode « route » seulement : ajouter sur le routeur interne la route du réseau VPN vers le serveur.
- Sur chaque site, laisser les postes sortir en **UDP 19302 et 3478** (STUN) : c'est ainsi qu'un poste connaît son adresse publique et sait s'il est sur site.

## Déploiement sur les postes

L'installation produit `Install-WireGuardAD.ps1`, déjà réglé pour votre domaine.

1. Télécharger l'installeur officiel `wireguard-amd64-<version>.msi` sur <https://download.wireguard.com/windows-client/>.
2. Créer une GPO et la lier d'abord à une OU contenant un ou deux postes pilotes.
3. Dans *Configuration ordinateur > Stratégies > Paramètres Windows > Scripts > Démarrage*, cliquer sur « Afficher les fichiers » et y déposer le script **et** le MSI.
4. Ajouter un script : nom `powershell.exe`, paramètres :
   `-ExecutionPolicy Bypass -File "\\<domaine>\SysVol\<domaine>\Policies\{<GUID de la GPO>}\Machine\Scripts\Startup\Install-WireGuardAD.ps1"`
5. Redémarrer un poste pilote **sur site**, attendre deux minutes, puis vérifier :

| À vérifier sur le poste | Attendu |
|---|---|
| `C:\Program Files\WireGuardAD\installation.log` | se termine par « Agent VPN en place. » |
| `C:\Program Files\WireGuardAD\derniere-configuration.txt` | date et heure de la configuration reçue, puis son empreinte |
| `C:\Program Files\WireGuardAD\agent.log` | « Nouvelle clé créée par le poste et acceptée par le serveur. », puis « Configuration chiffrée en … s. » |
| Sur site, `Get-Service WireGuardTunnel*` | aucun service |
| En partage de connexion 4G, une minute après | un service en cours d'exécution, et les partages réseau accessibles |

6. Élargir ensuite la GPO au reste du parc.

Le premier démarrage doit se faire sur site : c'est là que le poste dépose sa première clé et reçoit sa configuration.

### Clés des postes

Tout est automatique. Au premier contrôle du mois, sur site ou par le VPN :

1. le poste demande sa configuration. Le serveur répond qu'il n'a pas de clé de ce poste pour ce mois ;
2. le poste crée une clé privée et dépose la clé publique correspondante, avec son compte d'ordinateur ;
3. le serveur l'enregistre, et renvoie en quelques secondes une configuration avec une nouvelle adresse et une nouvelle clé partagée. Elle ne contient pas la clé privée : le poste l'ajoute lui-même, puis chiffre le tout.

La clé précédente reste valable pendant ce temps, car un poste éloigné reçoit sa nouvelle configuration à travers elle. Le serveur la supprime, avec toutes les autres clés de ce poste, à la synchronisation qui suit :

- sur site, le téléchargement de la nouvelle configuration ;
- à distance, la première connexion au VPN avec la nouvelle clé.

Si le dépôt échoue, le poste garde son ancienne configuration et réessaie une heure après. `agent.log` l'indique par « Clé non renouvelée », avec la raison.

Un poste qui ne dépose pas de nouvelle clé perd la dernière à la fin du mois suivant : une clé vit donc deux mois au maximum. Il en dépose une nouvelle à son retour sur site. La page **Postes** montre, avec la tuile « Sans clé de … », ceux qui n'ont pas encore déposé celle du mois.

### Mises à jour de WireGuard

Avec l'option « Mettre WireGuard à jour automatiquement » (oui par défaut), il n'y a rien à faire. Le MSI déposé dans la GPO sert à la première installation ; ensuite, chaque poste se met à jour seul :

- une fois par jour, entre 12 h 15 et 13 h 15, la tâche planifiée `WireGuardAD-MiseAJour` lance `wireguard.exe /update`, la commande officielle. Un poste éteint à ce moment-là le fait peu après son démarrage suivant ;
- WireGuard télécharge la nouvelle version sur `download.wireguard.com` et vérifie sa signature avant de l'installer ;
- un VPN en cours est coupé quelques secondes, puis relancé ;
- la mise à jour réinstalle le service « WireGuard Manager » : il est aussitôt retiré (voir ci-dessous).

**À prévoir :** les postes doivent pouvoir joindre `download.wireguard.com` en HTTPS. Une nouvelle version arrive sur tout le parc en un jour ou deux, sans essai préalable sur un poste pilote. Pour garder la main sur le calendrier, répondre **non** à cette option.

Pour contrôler un poste, lire `C:\Program Files\WireGuardAD\mise-a-jour.log` :

| Ligne du journal | Signification |
|---|---|
| « WireGuard 1.1.1 est à jour » | rien à faire |
| « WireGuard 1.1.1 -> … » | mise à jour réussie |
| « Mise à jour non faite … » | échec, avec le dernier message de WireGuard. Souvent un accès Internet bloqué. Nouvel essai le lendemain |
| « Agent occupé … » | nouvel essai le lendemain |

Pour essayer tout de suite : `Start-ScheduledTask WireGuardAD-MiseAJour`, dans un PowerShell administrateur. Pour voir une vraie mise à jour, déposer d'abord dans la GPO pilote une version plus ancienne, par exemple <https://download.wireguard.com/windows-client/wireguard-amd64-1.0.1.msi>, démarrer un poste qui n'a pas encore WireGuard, puis lancer cette commande. Remettre ensuite le MSI récent.

#### Sans la mise à jour automatique

Répondre **non** si vous avez déjà un outil de déploiement (Chocolatey, etc.), qui s'en charge alors à la place. Sinon, quand une nouvelle version paraît sur <https://download.wireguard.com/windows-client/> :

1. télécharger le nouveau MSI, **sans changer son nom** : le script y lit le numéro de version ;
2. le déposer dans le dossier de la GPO, à côté du script. L'ancien MSI peut être supprimé ;
3. chaque poste se met à jour à son prochain démarrage.

Le script n'installe jamais une version plus ancienne que celle du poste. Le résultat est dans `C:\Program Files\WireGuardAD\installation.log` :

| Ligne du journal | Signification |
|---|---|
| « WireGuard 1.1.1 est à jour » | rien à faire |
| « WireGuard … -> … : code 0 » | installation ou mise à jour réussie |
| « code 3010 » | réussie, un redémarrage est encore nécessaire |
| autre code, ou « Installation refusée » | échec, nouvel essai au prochain démarrage |
| « Aucun wireguard-amd64-<version>.msi » | MSI absent du dossier, ou renommé |

Pour changer d'avis plus tard : relancer `./install.sh`, changer la réponse, puis remplacer le script dans la GPO. Chaque poste applique le nouveau choix à son prochain démarrage.

### Protection de la configuration sur les postes

La configuration contient la clé privée du poste. Deux protections, sans réglage à faire :

- **Elle est chiffrée** par WireGuard lui-même, avec le mécanisme de Windows (DPAPI) et le compte Système du poste. Le fichier `C:\Program Files\WireGuardAD\<nom du tunnel>.conf.dpapi` est inutilisable une fois copié sur un autre PC.
- **La fenêtre WireGuard est désactivée.** L'agent gère seul le tunnel. Il retire donc, dans la minute, le service « WireGuard Manager », qui fournit l'icône et la fenêtre d'où un administrateur du poste peut ajouter, modifier ou exporter des tunnels. Si quelqu'un ouvre WireGuard depuis le menu Démarrer, la fenêtre se referme peu après, et le tunnel du kit n'y figure pas : c'est normal.

Pour chiffrer, l'agent installe ce service pendant quelques secondes : l'icône de WireGuard peut apparaître brièvement chez un utilisateur administrateur, en général une fois par mois. Si le chiffrement échoue, le poste garde sa configuration en clair, lisible par le compte Système seulement, pour ne pas perdre le VPN. `agent.log` l'indique alors par « Configuration non chiffrée », avec la raison, et l'agent réessaie toutes les heures.

Ces protections empêchent les copies faciles. Elles n'arrêtent ni un administrateur du poste décidé, ni quelqu'un qui a le disque entier entre les mains : **activer BitLocker sur les portables, et ne donner les droits d'administrateur local qu'en dernier recours.** En cas de doute sur un poste, désactiver son compte ordinateur dans l'AD : son accès est coupé en 10 minutes environ.

Pour un diagnostic, dans une invite administrateur : `wg show`, ou `wireguard /dumplog /tail | more`.

### Autres options de l'agent, désactivées par défaut

- **Redémarrage nocturne** : redémarre chaque nuit à 3 h les postes restés allumés. Sans effet sur un poste en veille.
- **Redémarrage des postes oubliés** : chaque jour à 13 h, un poste dont le dernier démarrage date de N jours ou plus (7 par défaut) affiche un avertissement, puis redémarre 30 minutes plus tard. Un poste en veille ou éteint à 13 h fait cette vérification à son retour. Cette option vise les portables seulement refermés le soir : ils ne redémarrent jamais, et le script de la GPO n'y passe donc plus. Avec le « démarrage rapide » de Windows, arrêter le PC ne compte pas comme un redémarrage.
- **Effacement des identifiants** : sur un poste qui n'a plus joint le domaine depuis N jours (90 par défaut), efface les mots de passe de domaine mémorisés par Windows (`NL$Control` et `NL$1` à `NL$100`, dans `HKLM\SECURITY\Cache`). Une ouverture de session hors ligne n'y est alors plus possible, jusqu'à ce que le poste joigne de nouveau le domaine. La date du dernier contact est la valeur `LastConnection` de la même clé, lisible par le compte Système seulement. En cas de doute (date absente, horloge reculée), l'agent efface si le domaine ne répond pas.

Ces options s'appliquent au démarrage suivant de chaque poste, une fois le script de la GPO remplacé. Un poste qui ne redémarre jamais doit donc être redémarré une première fois à la main.

## Certificats

Le kit suppose une autorité de certification intégrée au domaine (rôle « Services de certificats Active Directory », type *Entreprise*). Elle apporte trois choses : un certificat pour chaque contrôleur de domaine, donc LDAPS ; la confiance automatique de tous les PC ; la signature du certificat web.

**Si vous n'en avez pas**, installer ce rôle avant de commencer, de préférence sur un serveur membre plutôt que sur un contrôleur de domaine. Les contrôleurs obtiennent ensuite leur certificat d'eux-mêmes (`gpupdate /force` puis patienter, ou redémarrage). Le port 636 doit alors répondre.

**Plusieurs autorités** : relancer `Preparer-AD.ps1 -Autorite 'SERVEUR\NOM-DE-LA-CA'`.
**Modèle « Serveur Web » non publié** : le publier, ou indiquer le vôtre avec `-ModeleCertificat`.

### Renouvellement

Le certificat web a une durée limitée, souvent deux ans. **S'il expire, les postes ne peuvent plus déposer leurs clés** et perdent le VPN au plus tard deux mois après. Noter la date. `./install.sh --verifier` le signale quand il reste moins de 30 jours. Pour le renouveler :

1. relancer `./install.sh`, garder les réponses, et répondre **non** à « Les garder ? » pour les fichiers de l'AD ;
2. copier de nouveau le dossier sur le contrôleur de domaine et lancer `Preparer-AD.ps1`, en répondant **n** pour le compte existant (le keytab actuel reste bon) ;
3. renvoyer les fichiers et terminer. Les clés du serveur et des postes sont conservées.

## Utilisation courante

| Besoin | Commande |
|---|---|
| Contrôler l'installation | `./install.sh --verifier` |
| Voir les postes, les accès fixes et leur dernier contact | `wireguard-ad liste` |
| Créer un accès fixe | onglet Gestion, ou `wireguard-ad ajouter "Routeur 4G"` |
| Supprimer un accès fixe | onglet Gestion, ou `wireguard-ad supprimer "Routeur 4G"` |
| Synchroniser sans attendre | onglet Gestion, ou `wireguard-ad sync` |
| Couper un poste | désactiver son compte dans l'AD, puis `wireguard-ad sync` |
| Afficher la clé publique du serveur | onglet Gestion, ou `wireguard-ad cle-publique` |
| Changer la clé du serveur | onglet Gestion, ou `wireguard-ad nouvelle-cle` |
| Tout révoquer (les postes devront repasser sur site) | `wireguard-ad tout-effacer` |
| Changer un réglage | relancer `./install.sh`, puis remplacer le script de la GPO |

La page de monitoring est à l'adresse choisie à l'installation. S'y connecter avec un compte membre du groupe indiqué.

**Après un vol**, l'onglet **Connexions** garde l'historique du poste même une fois son accès supprimé : dates, durées et adresses publiques d'origine. Une connexion en cours au moment de la coupure porte la mention « Révoqué ». L'historique est conservé 30 jours : relever ce qui est utile avant.

**Changer la clé du serveur** coupe tous les VPN en cours. À réserver à une compromission du serveur. La reprise dépend de l'adresse publique de la clé, facultative à l'installation :

- **adresse configurée** : les postes éloignés relisent la nouvelle clé et reprennent seuls, en moins de 10 minutes environ ;
- **pas d'adresse** : ils doivent repasser sur site.

Les accès fixes, eux, restent coupés tant que la nouvelle clé publique n'est pas reportée dans leur configuration.

### VPN coupé à distance

Chaque minute, l'agent vérifie que le VPN répond encore. Sans aucun échange avec le serveur depuis 5 minutes, il démonte le tunnel, relit la clé du serveur si une adresse publique est configurée, puis le remonte. Il recommence toutes les 6 à 7 minutes tant que le serveur ne répond pas. `agent.log` l'indique par « VPN sans échange avec le serveur depuis plus de 5 minutes, relance. »

Cette ligne répétée sur **un seul poste** indique le plus souvent un réseau qui bloque le VPN (hôtel, Wi-Fi public) ou un poste dont la configuration a expiré : celui-ci doit repasser sur site. Sur **tous les postes** à la fois, vérifier le serveur et son accès Internet.

### Accès fixes (routeur 4G, prestataire, matériel hors domaine)

Ils ne dépendent pas de l'AD et leur clé ne change pas chaque mois. Pour en créer un : onglet **Gestion** du monitoring, ou `wireguard-ad ajouter "Routeur 4G de la piscine"`.

- **La configuration ne s'affiche qu'une fois**, en texte et en QR code (pour l'application WireGuard d'un téléphone). La copier aussitôt sur l'équipement : la clé privée n'est pas conservée sur le serveur. Configuration perdue : supprimer l'accès et en créer un autre.
- L'accès est actif tout de suite, avec une adresse en `<réseau VPN>.250.x` et **les mêmes réseaux que les postes**. Cette clé reste valable jusqu'à sa suppression : supprimer l'accès dès qu'il ne sert plus.
- La suppression coupe l'accès immédiatement.
- Qui a créé ou supprimé quoi, et quand, est enregistré. Dans l'onglet, c'est le compte connecté ; en ligne de commande, le nom est demandé.

### Sauvegarde

Sauvegarder `/etc/wireguard`, `/root/wireguard-ad` et le dossier du kit, **dans un endroit chiffré** : ces dossiers contiennent la clé privée du serveur et les clés Kerberos du compte de service. Les clés privées des postes n'y sont pas. L'historique du monitoring est dans `/opt/wireguard-monitor/data`, le suivi des accès fixes dans `/var/log/wireguard-ad/acces-fixes.log`.

## Dépannage

| Symptôme | Pistes |
|---|---|
| « connexion à l'AD impossible » à l'étape 5 | Heure du serveur, DNS, ou `Preparer-AD.ps1` relancé depuis l'envoi du keytab. |
| Un contrôleur est refusé en LDAPS | Il n'a pas de certificat à son nom, ou celui-ci vient d'une autre autorité. |
| Le poste ne reçoit rien, 401 dans le journal | Le poste n'a pas présenté de ticket Kerberos : heure du poste, nom du site, enregistrement DNS. |
| 403 dans le journal | Ticket refusé : le keytab ne correspond plus au compte. Mettre `debug` à la place de `warn` dans `/etc/nginx/sites-available/wireguard-ad`, recharger nginx et lire `kerberos-error.log`. |
| 404 dans le journal | Normal juste avant un dépôt (`PUT /wireguard-key`). Répété : le poste n'est pas dans les OU choisies, voir `gestion.log`. |
| Clé déposée mais « Clé refusée » dans `gestion.log` | La raison suit : poste absent des OU choisies, format non valide, ou clé déjà utilisée. |
| Dépôts sans effet avant 10 minutes | Service `wireguard-ad-cles.path` arrêté : `systemctl status wireguard-ad-cles.path`. |
| VPN monté mais rien ne répond | Mode « route » : route absente du routeur interne. Sinon, réseau interne oublié dans les réponses, ou règles effacées par un autre outil : `./install.sh --verifier` le dit, `systemctl restart wireguard-ad-reseau` les remet. |
| Téléphones logiciels : appel muet entre deux postes en VPN | Les clients du VPN ne se joignent pas entre eux. Régler le central téléphonique pour que la voix passe toujours par lui, sans liaison directe entre téléphones (« direct media »). Son réseau doit faire partie des réseaux internes déclarés. |
| Le VPN ne se monte pas dehors | Redirection UDP du routeur, ou poste jamais démarré sur site depuis la GPO. |
| Le VPN reste monté sur site | Adresse de sortie Internet de ce site absente des réponses. |
| « Adresse publique introuvable » dans `agent.log` | Le réseau du poste bloque STUN (UDP 19302 et 3478 en sortie). Le poste prend quand même sa configuration s'il joint le serveur, mais ne monte ni ne retire le VPN. |
| Monitoring : mot de passe refusé | Compte hors du groupe. Après 3 échecs, attendre 30 minutes. Cause exacte : `journalctl -u wireguard-monitor`. |

Journaux du serveur, dans `/var/log/wireguard-ad/` : `gestion.log` (synchronisations et clés déposées), `acces-fixes.log` (accès fixes créés et supprimés, changements de clé du serveur), `kerberos.log` (demandes des postes), `kerberos-error.log`.

## Désinstallation

Sur les postes : retirer la GPO, supprimer les tâches planifiées `WireGuardAD-*`, désinstaller WireGuard et supprimer `C:\Program Files\WireGuardAD`.

Sur le serveur :

```
systemctl disable --now wg-quick@wg0 wireguard-ad-cles.path wireguard-monitor wireguard-stats-collector.timer wireguard-ad-pare-feu wireguard-ad-reseau
rm /etc/cron.d/wireguard-ad /etc/nginx/sites-enabled/wireguard-ad
systemctl reload nginx
```

Dans l'AD : supprimer le compte de service (`svc-wgweb` par défaut), le groupe `WireGuard-Monitoring` et l'enregistrement DNS.

## Contenu du kit

| Fichier | Rôle |
|---|---|
| `install.sh` | installation guidée, relance, contrôle (`--verifier`), aperçu des fichiers (`--apercu DOSSIER`) |
| `ad/Preparer-AD.ps1` | à lancer une fois sur un contrôleur de domaine (version à compléter par `install.sh`) |
| `client/Install-WireGuardAD.ps1` | script des postes (version à compléter par `install.sh`) |
| `serveur/wireguard-ad` | synchronisation avec l'AD, gestion des clés et des accès fixes |
| `serveur/monitoring/` | pages de suivi et de gestion |
| `serveur/modeles/` | configuration de nginx, du pare-feu, de Kerberos et des services |
| `serveur/outils.py` | fonctions utilisées par `install.sh` |

Les fichiers des dossiers `ad` et `client` contiennent des marques `{{...}}`. Utiliser les versions produites par `install.sh`, pas celles-ci.

# wireguard-AD

Kit d'installation d'un serveur VPN WireGuard relié à Active Directory, pour les PC Windows d'un domaine. Serveur sous Debian 13.

- **Accès automatique** : chaque ordinateur actif des OU choisies obtient sa configuration par Kerberos, avec son compte d'ordinateur. Aucun mot de passe ni fichier à distribuer.
- **VPN automatique** : monté quand le poste est à l'extérieur, retiré quand il est sur site.
- **Clés privées créées par les postes**, renouvelées chaque mois et chiffrées sur place (DPAPI). Le serveur ne reçoit que les clés publiques.
- **Révocation** : un compte d'ordinateur désactivé ou supprimé dans l'AD perd son accès en 10 minutes environ.
- **Accès fixes** pour le matériel hors domaine (routeur 4G, téléphone, prestataire), avec QR code.
- **Page web** réservée à un groupe AD : postes connectés, trafic, historique et gestion des accès.
- **En option** : mise à jour automatique de WireGuard, redémarrage des postes oubliés, effacement des identifiants de domaine mémorisés.

## État du projet

**À essayer sur un ou deux postes pilotes avant tout déploiement.**

- La partie serveur a été essayée de bout en bout sur Debian 13 avec un domaine de test Samba.
- Les accès fixes, l'onglet Gestion et le dépôt des clés par les postes ont été essayés avec un AD simulé.
- Les deux scripts PowerShell n'ont pas encore été exécutés sous cette forme sur un domaine Windows.

## Installation

Lire d'abord [LISEZMOI.md](LISEZMOI.md) : prérequis, points de sécurité, déploiement par GPO, utilisation et dépannage.

Sur un serveur Debian 13 neuf, en root :

```
apt install git tmux
git clone https://github.com/PocketFR/wireguard-AD.git
cd wireguard-AD
tmux
./install.sh
```

Le script pose ses questions une par une. Les services ne sont modifiés qu'après le récapitulatif.

Les réponses et les clés sont enregistrées hors de ce dossier, dans `/root/wireguard-ad` et `/etc/wireguard`. Ne jamais les publier.

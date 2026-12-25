#!/bin/bash
#
# Installation guidée d'un serveur VPN WireGuard relié à Active Directory (Debian 13).
#
#   ./install.sh                 installation guidée ; peut être interrompue et relancée
#   ./install.sh --verifier      contrôler un serveur déjà installé
#   ./install.sh --apercu DIR    écrire les fichiers dans DIR sans toucher au système
#                                (à partir de REPONSES=fichier, sinon des réponses déjà données)

set -Eeuo pipefail
ICI=$(cd "$(dirname "$0")" && pwd)
TRAVAIL=${TRAVAIL:-/root/wireguard-ad}         # réponses, clé web : ne quitte jamais le serveur
REPONSES=${REPONSES:-$TRAVAIL/reponses.conf}
OUTILS="$ICI/serveur/outils.py"
MODELES="$ICI/serveur/modeles"
export LC_ALL=C.UTF-8 PYTHONDONTWRITEBYTECODE=1
R=""                                           # racine d'écriture (--apercu)
umask 077

# Réglages, dans l'ordre du fichier vpn.conf. Les AD_OU_<n> s'y ajoutent.
REGLAGES=(AD_DOMAIN AD_REALM AD_NETBIOS AD_BASE_DN AD_DCS AD_SERVICE AD_ADMIN_GROUP
    SERVEUR_IP LAN_IF WEB_FQDN VPN_ENDPOINT VPN_PORT VPN_PREFIX VPN_MTU VPN_DNS VPN_ROUTES
    RESEAUX_INTERNES RESEAUX_SSH SITE_PUBLIC_IPS PUBKEY_URL ROUTAGE PARE_FEU
    OPTION_MAJ OPTION_REDEMARRAGE OPTION_REDEMARRAGE_ANCIEN REDEMARRAGE_JOURS
    OPTION_EFFACEMENT EFFACEMENT_JOURS TUNNEL)

#------------------------------------------------------------------ affichage et questions
if [ -t 1 ]; then G=$'\e[1m' V=$'\e[32m' J=$'\e[33m' X=$'\e[31m' B=$'\e[36m' N=$'\e[0m'; else G='' V='' J='' X='' B='' N=''; fi
titre()     { printf '\n%s== %s%s\n' "$B$G" "$*" "$N"; }
info()      { printf '   %s\n' "$*"; }
ok()        { printf ' %s✔%s %s\n' "$V" "$N" "$*"; }
attention() { printf ' %s!%s %s\n' "$J" "$N" "$*"; }
echec()     { printf ' %s✘%s %s\n' "$X" "$N" "$*"; }
stop()      { printf '\n%sArrêt : %s%s\n' "$X" "$*" "$N" >&2; trap - ERR; exit 1; }
trap 'printf "\n%sArrêt inattendu à la ligne %s : %s%s\nCorriger le problème puis relancer : les réponses données sont conservées.\n" "$X" "$LINENO" "$BASH_COMMAND" "$N" >&2' ERR

outil() { python3 "$OUTILS" "$@"; }

les_ou() { compgen -v AD_OU_ | sort -V || true; }   # noms des variables AD_OU_1, AD_OU_2...
enregistrer() {
    local v
    install -d -m 700 "$(dirname "$REPONSES")"
    {
        echo "# Réglages du serveur VPN WireGuard, écrits par install.sh"
        for v in "${REGLAGES[@]}" $(les_ou); do
            [ -z "${!v+x}" ] || printf "%s='%s'\n" "$v" "${!v//\'/\'\\\'\'}"
        done
    } > "$REPONSES.tmp"
    mv "$REPONSES.tmp" "$REPONSES"
}

# demander VARIABLE "question" "valeur proposée" [validation] : la validation affiche la valeur
# normalisée, ou un message d'erreur sur la sortie d'erreur
demander() {
    local var=$1 question=$2 propose=${!1:-$3} validation=${4:-v_libre} reponse valeur
    while :; do
        printf ' %s?%s %s%s : ' "$B" "$N" "$question" "${propose:+ [$propose]}"
        IFS= read -r reponse || stop "saisie interrompue"
        reponse=${reponse:-$propose}
        if valeur=$("$validation" "$reponse" 2>&1); then break; fi
        echec "$valeur"
    done
    printf -v "$var" '%s' "$valeur"
    enregistrer
}
confirmer() {   # confirmer "question" [o|n]
    local defaut=${2:-o} reponse
    while :; do
        printf ' %s?%s %s [%s] : ' "$B" "$N" "$1" "$([ "$defaut" = o ] && echo O/n || echo o/N)"
        read -r reponse || stop "saisie interrompue"
        case "${reponse:-$defaut}" in [oO]*) return 0 ;; [nN]*) return 1 ;; esac
    done
}

v_libre()   { [ -n "$1" ] && echo "$1" || { echo "une réponse est nécessaire"; return 1; }; }
v_domaine() { local d=${1,,}; [[ $d =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]+$ ]] && echo "$d" || { echo "nom complet attendu, par exemple mairie.local"; return 1; }; }
v_domaines(){ local d s=""; for d in ${1//,/ }; do s+="$(v_domaine "$d") " || { echo "$d : nom complet attendu"; return 1; }; done; [ -n "$s" ] && echo "${s% }" || { echo "indiquer au moins un contrôleur"; return 1; }; }
v_web()     { local d; d=$(v_domaine "$1") || { echo "$d"; return 1; }; [[ $d == *".$AD_DOMAIN" && ${d%".$AD_DOMAIN"} != *.* ]] && echo "$d" || { echo "le nom doit être de la forme xxx.$AD_DOMAIN"; return 1; }; }
v_ip()      { python3 -c 'import ipaddress,sys; print(ipaddress.IPv4Address(sys.argv[1].strip()))' "$1" 2>/dev/null || { echo "adresse IPv4 attendue"; return 1; }; }
v_ips()     { local i s=""; for i in ${1//,/ }; do s+="$(v_ip "$i") " || { echo "$i n'est pas une adresse IPv4"; return 1; }; done; [ -n "$s" ] && echo "${s% }" || { echo "indiquer au moins une adresse"; return 1; }; }
v_point_acces() { local x; x=$(v_ip "$1") || x=$(v_domaine "$1") || { echo "adresse IP ou nom complet attendu"; return 1; }; echo "$x"; }
v_port()    { [[ $1 =~ ^[0-9]+$ ]] && [ "$1" -ge 1 ] && [ "$1" -le 65535 ] && echo "$1" || { echo "nombre entre 1 et 65535 attendu"; return 1; }; }
v_jours()   { [[ $1 =~ ^[0-9]+$ ]] && [ "$1" -ge 7 ] && [ "$1" -le 3650 ] && echo "$1" || { echo "nombre de jours attendu, 7 au minimum"; return 1; }; }
v_reseaux() { outil reseaux "$1"; }
v_prefixe() { outil prefixe "$1" "$RESEAUX_INTERNES"; }
v_url()     { [ "$1" = aucune ] || [ -z "$1" ] && { echo ""; return; }; [[ $1 =~ ^https://[^[:space:]\'\"]+$ ]] && echo "$1" || { echo "adresse https:// attendue, ou « aucune »"; return 1; }; }
v_ouinon()  { case "${1,,}" in o|oui) echo oui ;; n|non) echo non ;; *) echo "répondre oui ou non"; return 1 ;; esac; }
v_routage() { case "${1,,}" in 1|nat) echo nat ;; 2|route) echo route ;; *) echo "répondre 1 ou 2"; return 1 ;; esac; }
v_compte()  { [[ $1 =~ ^[A-Za-z][A-Za-z0-9._-]{0,19}$ ]] && echo "$1" || { echo "20 caractères au plus : lettres sans accent, chiffres, point, tiret"; return 1; }; }
v_interface() { [ -d "/sys/class/net/$1" ] && echo "$1" || { echo "interface inconnue"; return 1; }; }

#------------------------------------------------------------------ accès à l'AD
KEYTAB_AD=""; CA=""
ldap() {   # ldap <options ldapsearch...>, avec le compte de service
    local dc uris=""
    for dc in ${DC_TEST:-$AD_DCS}; do uris+="ldaps://$dc "; done
    KRB5_CLIENT_KTNAME="FILE:$KEYTAB_AD" KRB5CCNAME="MEMORY:install" LDAPTLS_CACERT="$CA" LDAPTLS_REQCERT=demand \
        ldapsearch -Q -Y GSSAPI -O maxssf=0 -o nettimeout=10 -o ldif-wrap=no -E pr=500/noprompt -LLL -H "${uris% }" "$@"
}
FILTRE_POSTES='(&(objectCategory=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'

#------------------------------------------------------------------ étapes
etape_controles() {
    titre "1/9  Contrôle du serveur"
    [ "$(id -u)" -eq 0 ] || stop "à lancer en root (sudo ./install.sh)"
    # shellcheck disable=SC1091
    . /etc/os-release
    [ "${ID:-}" = debian ] || stop "ce kit est prévu pour Debian"
    if [ "${VERSION_ID:-0}" = 13 ]; then ok "Debian 13"; else
        attention "Debian ${VERSION_ID:-inconnue} : ce kit a été préparé et testé pour Debian 13"
        confirmer "Continuer quand même ?" n || exit 0
    fi
    if [ ! -f /etc/wireguard/vpn.conf ] && compgen -G '/etc/wireguard/*.conf' > /dev/null; then
        stop "une configuration WireGuard existe déjà dans /etc/wireguard et ne vient pas de ce kit. Utiliser un serveur neuf."
    fi
    [ ! -f /etc/wireguard/vpn.conf ] || attention "serveur déjà installé par ce kit : les clés seront gardées, la configuration mise à jour"
    if [ -z "${SSH_CONNECTION:-}" ] || [ -n "${TMUX:-}${STY:-}" ]; then :; else
        info "Conseil : lancer ce script dans tmux ou screen, pour ne pas le perdre si la connexion SSH se coupe."
    fi
}

etape_paquets() {
    titre "2/9  Paquets"
    local paquets=(wireguard-tools nginx libnginx-mod-http-auth-spnego krb5-user ldap-utils libsasl2-modules-gssapi-mit
        python3 python3-flask python3-flask-httpauth nftables cron logrotate openssl curl bind9-dnsutils qrencode) p manquants=()
    for p in "${paquets[@]}"; do
        dpkg-query -W -f '${Status}' "$p" 2>/dev/null | grep -q 'ok installed' || manquants+=("$p")
    done
    if [ ${#manquants[@]} -gt 0 ]; then
        info "À installer : ${manquants[*]}"
        confirmer "Installer ces paquets depuis les dépôts Debian ?" || exit 0
        apt-get update -q
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q "${manquants[@]}"
    fi
    # Essai réel : dans un conteneur, modinfo échoue même si l'hôte fournit WireGuard
    local essai="wgt$$" erreur
    if erreur=$(ip link add "$essai" type wireguard 2>&1); then
        ip link del "$essai"
    elif systemd-detect-virt --container --quiet; then
        stop "interface WireGuard impossible à créer ($erreur). Conteneur : lancer « modprobe wireguard » sur l'hôte et vérifier les droits réseau du conteneur"
    else
        stop "interface WireGuard impossible à créer ($erreur). Si le noyau vient d'être mis à jour, redémarrer le serveur"
    fi
    ok "Paquets en place"
    if [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ]; then ok "Horloge synchronisée"
    else attention "Horloge non synchronisée : Kerberos refuse un écart de plus de 5 minutes avec les contrôleurs de domaine (paquet systemd-timesyncd ou chrony)"; fi
}

etape_domaine() {
    titre "3/9  Domaine Active Directory"
    local trouve dc
    trouve=$(awk '/^(search|domain)/{print $2; exit}' /etc/resolv.conf 2>/dev/null || true)
    demander AD_DOMAIN "Nom DNS du domaine" "$trouve" v_domaine
    AD_REALM=${AD_DOMAIN^^}
    trouve=$(dig +short +time=3 +tries=1 SRV "_ldap._tcp.dc._msdcs.$AD_DOMAIN" 2>/dev/null | awk '$4{sub(/\.$/,"",$4); print tolower($4)}' | sort -u | head -n 4 | xargs || true)
    if [ -n "$trouve" ]; then ok "Contrôleurs trouvés dans le DNS : $trouve"
    else attention "Contrôleurs introuvables dans le DNS : /etc/resolv.conf doit pointer vers les serveurs DNS du domaine"; fi
    demander AD_DCS "Contrôleurs de domaine à interroger" "$trouve" v_domaines
    for dc in $AD_DCS; do
        if timeout 4 bash -c "</dev/tcp/$dc/636" 2>/dev/null; then ok "$dc répond en LDAPS (636)"
        else attention "$dc ne répond pas en LDAPS (port 636) : pare-feu, ou pas de certificat sur ce contrôleur"; fi
    done
    LAN_IF=${LAN_IF:-$(ip -o route show default | awk '{print $5; exit}')}
    demander LAN_IF "Interface réseau de ce serveur" "$LAN_IF" v_interface
    demander SERVEUR_IP "Adresse IP de ce serveur (fixe)" "$(ip -4 -o addr show dev "$LAN_IF" | awk '{sub(/\/.*/,"",$4); print $4; exit}')" v_ip
    demander WEB_FQDN "Nom du site de distribution et de monitoring" "wireguard.$AD_DOMAIN" v_web
    info "Compte de service créé pour ce serveur. Ne pas donner un compte déjà utilisé : son mot de passe serait changé."
    demander AD_SERVICE "Nom du compte de service" svc-wgweb v_compte
    enregistrer
}

preparer_echange() {
    local compte dossier
    compte=${SUDO_USER:-$(logname 2>/dev/null || echo root)}   # root est souvent refusé par SSH
    dossier=$(getent passwd "$compte" | cut -d: -f6)/wireguard-ad-echange
    ECHANGE=$dossier
    ECHANGE_SCP="$compte@$SERVEUR_IP:$dossier/"
    install -d -m 700 -o "$compte" "$dossier"
    COMPTE_ECHANGE=$compte
}
rendre() {   # rendre <modèle> <destination> [mode] [options] ; réglages + valeurs calculées
    local tmp; tmp=$(mktemp)
    {
        cat "$REPONSES"
        printf "URL_CONFIG='https://%s/wireguard-config'\n" "$WEB_FQDN"
        printf "ECHANGE_SCP='%s'\n" "${ECHANGE_SCP:-}"
        if [ "${ROUTAGE:-}" = nat ]; then printf "REGLE_NAT='%s'\n" "iifname \"wg0\" oifname \"$LAN_IF\" masquerade"
        else echo "REGLE_NAT='# Pas de NAT : le routeur interne a une route vers le réseau du VPN'"; fi
    } > "$tmp"
    install -d -m 755 "$(dirname "$2")"
    outil rendre "$tmp" "$1" "$2.nouveau" "${4:-}"
    chmod "${3:-644}" "$2.nouveau"
    mv "$2.nouveau" "$2"
    rm -f "${tmp:?}"
}

etape_echange() {
    titre "4/9  Préparation de l'Active Directory"
    preparer_echange
    local f suite
    if [ ! -s "$TRAVAIL/web.key" ]; then openssl genrsa -out "$TRAVAIL/web.key" 3072 2>/dev/null; fi
    KEYTAB_AD="$TRAVAIL/ad-sync.keytab"; CA="$TRAVAIL/autorite.pem"
    if [ -s "$TRAVAIL/wgweb.keytab" ] && [ -s "$TRAVAIL/serveur.pem" ] && [ -s "$CA" ] && verifier_fichiers "$TRAVAIL" > /dev/null; then
        ok "Fichiers de l'AD déjà reçus"
        confirmer "Les garder ?" && return 0
    fi
    openssl req -new -key "$TRAVAIL/web.key" -subj "/CN=$WEB_FQDN" -addext "subjectAltName=DNS:$WEB_FQDN" -out "$ECHANGE/$WEB_FQDN.csr"
    rendre "$ICI/ad/Preparer-AD.ps1" "$ECHANGE/Preparer-AD.ps1" 600 windows
    chown "$COMPTE_ECHANGE" "$ECHANGE"/*
    cat <<FIN

   ${G}À faire maintenant sur un contrôleur de domaine${N}, dans PowerShell ouvert en administrateur du domaine :

     mkdir C:\\WireGuard-AD
     scp "${ECHANGE_SCP}*" C:\\WireGuard-AD
     powershell -ExecutionPolicy Bypass -File C:\\WireGuard-AD\\Preparer-AD.ps1

   Le script affiche à la fin la commande scp qui renvoie ici trois fichiers :
     wgweb.keytab   clé Kerberos du compte de service (secrète)
     serveur.cer    certificat du site
     autorite.pem   certificat de l'autorité du domaine

   Sans scp : copier les fichiers par un autre moyen, dans $ECHANGE
   Sans autorité de certification dans le domaine : voir LISEZMOI.md, partie « Certificats ».
FIN
    while :; do
        printf '\n %s?%s Entrée quand les trois fichiers sont arrivés, q pour arrêter et reprendre plus tard : ' "$B" "$N"
        read -r suite || stop "saisie interrompue"
        [ "$suite" != q ] || { info "Relancer ./install.sh pour reprendre ici."; exit 0; }
        # Renouvellement du certificat seul : le keytab déjà reçu reste valable
        [ -s "$ECHANGE/wgweb.keytab" ] || [ ! -s "$TRAVAIL/wgweb.keytab" ] || install -m 600 "$TRAVAIL/wgweb.keytab" "$ECHANGE/wgweb.keytab"
        for f in wgweb.keytab serveur.cer autorite.pem; do [ -s "$ECHANGE/$f" ] || { echec "$f manque dans $ECHANGE"; continue 2; }; done
        verifier_fichiers "$ECHANGE" || continue
        break
    done
    # Les fichiers valides rejoignent le dossier de travail ; le keytab ne reste pas dans le dossier d'échange
    install -m 600 "$ECHANGE/wgweb.keytab" "$TRAVAIL/wgweb.keytab"
    install -m 644 "$ECHANGE/autorite.pem" "$CA"
    lire_certificat "$ECHANGE/serveur.cer" > "$TRAVAIL/serveur.pem"
    outil alias "$TRAVAIL/wgweb.keytab" "$KEYTAB_AD" "$AD_SERVICE"
    rm -f "${ECHANGE:?}/wgweb.keytab"
    attention "Penser à supprimer aussi wgweb.keytab du contrôleur de domaine"
}
lire_certificat() { openssl x509 -in "$1" 2>/dev/null || openssl x509 -inform der -in "$1"; }
verifier_fichiers() {   # certificat, clé et keytab cohérents ?
    local d=$1 cer=$1/serveur.cer pem faute=0 principal
    [ -s "$cer" ] || cer=$d/serveur.pem
    pem=$(lire_certificat "$cer" 2>/dev/null) || { echec "serveur.cer n'est pas un certificat"; return 1; }
    [ "$(openssl x509 -pubkey -noout <<< "$pem")" = "$(openssl pkey -in "$TRAVAIL/web.key" -pubout)" ] \
        && ok "Le certificat correspond à la clé du serveur" || { echec "le certificat ne vient pas de la demande de ce serveur : refaire signer $WEB_FQDN.csr"; faute=1; }
    openssl x509 -noout -checkhost "$WEB_FQDN" <<< "$pem" | grep -q 'does match' \
        && ok "Il porte bien le nom $WEB_FQDN" || { echec "le certificat ne porte pas le nom $WEB_FQDN"; faute=1; }
    openssl verify -CAfile "$d/autorite.pem" <(echo "$pem") > /dev/null 2>&1 \
        && ok "Il est signé par autorite.pem" || { echec "le certificat n'est pas validé par autorite.pem (chaîne incomplète ?)"; faute=1; }
    principal=$(outil keytab "$d/wgweb.keytab" 2>&1 | head -n 1)
    [[ $principal == "HTTP/$WEB_FQDN@$AD_REALM 18 "* ]] \
        && ok "Le keytab est au bon nom, en AES256" || { echec "keytab inattendu : $principal"; faute=1; }
    return $faute
}

etape_ad() {
    titre "5/9  Lecture de l'AD et choix des postes"
    local base dc reponse n i liste choix ou compte groupes
    # Kerberos avant tout : nécessaire à toutes les lectures
    ecrire_krb5
    base=$(ldap -b '' -s base defaultNamingContext configurationNamingContext 2>&1) || { echo "$base" | sed 's/^/     /'; stop "connexion à l'AD impossible avec le compte $AD_SERVICE. Causes fréquentes : horloge décalée, keytab périmé (Preparer-AD.ps1 relancé ?), certificat LDAPS d'une autre autorité."; }
    AD_BASE_DN=$(outil attribut defaultNamingContext <<< "$base")
    for dc in $AD_DCS; do
        if DC_TEST=$dc ldap -b '' -s base defaultNamingContext > /dev/null 2>&1; then ok "$dc : connexion Kerberos et certificat LDAPS valides"
        else attention "$dc : connexion LDAPS refusée (certificat absent, ou au mauvais nom)"; fi
    done
    AD_NETBIOS=$(ldap -b "CN=Partitions,$(outil attribut configurationNamingContext <<< "$base")" "(&(objectCategory=crossRef)(nCName=$AD_BASE_DN)(nETBIOSName=*))" nETBIOSName | outil attribut nETBIOSName | head -n 1)
    [ -n "$AD_NETBIOS" ] || demander AD_NETBIOS "Nom NetBIOS du domaine" "$(tr '[:lower:]' '[:upper:]' <<< "${AD_DOMAIN%%.*}")"
    TUNNEL=$(tr -cd 'A-Za-z0-9_-' <<< "$AD_NETBIOS" | cut -c1-15)
    ok "Domaine $AD_NETBIOS ($AD_BASE_DN)"

    liste=$(ldap -b "$AD_BASE_DN" "$FILTRE_POSTES" dn | outil conteneurs)
    [ -n "$liste" ] || stop "aucun compte d'ordinateur actif visible dans l'AD"
    mapfile -t LISTE_OU <<< "$liste"
    info "Emplacements contenant des ordinateurs actifs :"
    for i in "${!LISTE_OU[@]}"; do printf '   %3d) %4d poste(s)  %s\n' $((i + 1)) "${LISTE_OU[i]%%$'\t'*}" "${LISTE_OU[i]#*$'\t'}"; done
    cat <<FIN

   Choisir ceux dont les postes auront le VPN. Les sous-OU sont comprises.
   Ne pas prendre les serveurs ni « Domain Controllers ». Tout poste désactivé, supprimé ou déplacé
   hors de ces emplacements perdra son accès en 10 minutes environ, sans confirmation.
FIN
    if [ -n "$(les_ou)" ]; then
        info "Choix actuel :"; for i in $(les_ou); do info "  ${!i}"; done
        confirmer "Le garder ?" || for i in $(les_ou); do unset "$i"; done
    fi
    while [ -z "$(les_ou)" ]; do
        printf ' %s?%s Numéros séparés par des espaces, ou chemin LDAP complet (OU=...,DC=...) : ' "$B" "$N"
        IFS= read -r reponse || stop "saisie interrompue"
        n=0
        if [[ $reponse == *=* ]]; then
            if ldap -b "$reponse" -s base dn > /dev/null 2>&1; then AD_OU_1=$reponse; else echec "emplacement introuvable"; fi
            continue
        fi
        for choix in ${reponse//,/ }; do
            if ! [[ $choix =~ ^[0-9]+$ ]] || [ "$choix" -lt 1 ] || [ "$choix" -gt ${#LISTE_OU[@]} ]; then
                echec "numéro inconnu : $choix"; for i in $(les_ou); do unset "$i"; done; continue 2
            fi
            n=$((n + 1)); printf -v "AD_OU_$n" '%s' "${LISTE_OU[choix - 1]#*$'\t'}"
        done
    done
    enregistrer
    compte=$(for ou in $(les_ou); do ldap -b "${!ou}" "$FILTRE_POSTES" sAMAccountName | outil attribut sAMAccountName; done | sort -u | wc -l)
    ok "$compte poste(s) auront un accès VPN"

    info "Groupe autorisé à consulter le monitoring et à gérer le VPN (Preparer-AD.ps1 a créé « WireGuard-Monitoring »)."
    info "Ses membres peuvent créer des accès VPN et changer la clé du serveur : le réserver aux administrateurs."
    while :; do
        [ -z "${AD_ADMIN_GROUP:-}" ] || { info "Actuel : $AD_ADMIN_GROUP"; confirmer "Le garder ?" && break; }
        printf ' %s?%s Nom du groupe [WireGuard-Monitoring] : ' "$B" "$N"
        IFS= read -r reponse || stop "saisie interrompue"
        reponse=${reponse:-WireGuard-Monitoring}
        [[ $reponse != *[\\*\(\)]* ]] || { echec "caractère non accepté"; continue; }
        groupes=$(ldap -b "$AD_BASE_DN" "(&(objectCategory=group)(sAMAccountName=$reponse))" dn | outil attribut dn)
        [ -n "$groupes" ] || { echec "groupe introuvable : $reponse"; continue; }
        AD_ADMIN_GROUP=$groupes; break
    done
    enregistrer
    ok "Monitoring : $AD_ADMIN_GROUP"
}
ecrire_krb5() {
    [ ! -f /etc/krb5.conf ] || grep -q 'install.sh (WireGuard)' /etc/krb5.conf || cp -n /etc/krb5.conf /etc/krb5.conf.avant-wireguard
    rendre "$MODELES/krb5.conf" "$R/etc/krb5.conf"
}

etape_reseau() {
    titre "6/9  Réseau"
    local lan public dns ssh
    lan=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_interface(sys.argv[1]).network)' "$(ip -4 -o addr show dev "$LAN_IF" | awk '{print $4; exit}')")
    info "Réseaux internes que les postes doivent joindre par le VPN (tous vos sites)."
    demander RESEAUX_INTERNES "Réseaux, séparés par des espaces" "$lan" v_reseaux
    VPN_ROUTES=$(outil routes "$RESEAUX_INTERNES")

    info "Réseau attribué au VPN : un /16 privé inutilisé chez vous."
    demander VPN_PREFIX "Deux premiers nombres" "$(outil prefixe auto "$RESEAUX_INTERNES")" v_prefixe

    dns=""; for d in $AD_DCS; do dns+="$(dig +short +time=3 +tries=1 A "$d" 2>/dev/null | head -n 1) "; done
    demander VPN_DNS "Serveurs DNS internes pour les postes en VPN" "$(xargs <<< "$dns")" v_ips

    public=$(dig -4 +short +time=3 +tries=1 myip.opendns.com @208.67.222.222 2>/dev/null | grep -E '^[0-9.]+$' || true)
    info "Adresse que les postes contacteront depuis Internet : IP publique fixe, ou nom DNS public."
    demander VPN_ENDPOINT "Adresse publique du VPN" "$public" v_point_acces
    info "Port UDP à rediriger vers ce serveur. 443 passe mieux depuis les hôtels et Wi-Fi publics ; 51820 est l'usage courant."
    demander VPN_PORT "Port UDP" 443 v_port
    VPN_MTU=${VPN_MTU:-1340}

    info "Un poste se sait « sur site » quand son adresse publique est l'une des vôtres : le VPN est alors retiré."
    info "Donner les adresses de sortie Internet de TOUS vos sites."
    demander SITE_PUBLIC_IPS "Adresses publiques de vos sites" "$public" v_ips

    cat <<FIN
   Retour des paquets du réseau interne vers les postes en VPN :
     1) NAT    ce serveur masque les postes derrière son adresse. Rien à régler ailleurs,
               mais vos serveurs voient tous les postes VPN avec l'adresse $SERVEUR_IP.
     2) route  chaque poste garde son adresse. Il faut ajouter sur votre routeur
               la route $VPN_PREFIX.0.0/16 vers $SERVEUR_IP.
FIN
    demander ROUTAGE "Votre choix (1 ou 2)" nat v_routage

    info "Facultatif : adresse https publique renvoyant la clé du serveur (proxy inverse vers https://$SERVEUR_IP/server.pub)."
    info "Elle permet aux postes éloignés de suivre un changement de clé du serveur. Sinon, ils devront repasser sur site."
    demander PUBKEY_URL "Adresse, ou « aucune »" aucune v_url

    ssh=$(awk '{print $1}' <<< "${SSH_CONNECTION:-}"); [[ $ssh =~ ^[0-9.]+$ ]] || ssh=""
    demander PARE_FEU "Installer le pare-feu fourni (VPN public ; web et SSH internes seulement)" oui v_ouinon
    RESEAUX_SSH=${RESEAUX_SSH:-$lan}
    if [ "$PARE_FEU" = oui ]; then
        demander RESEAUX_SSH "Réseaux autorisés en SSH" "$lan" v_reseaux
        if [ -n "$ssh" ] && ! python3 -c 'import ipaddress as i,sys; sys.exit(not any(i.ip_address(sys.argv[1]) in i.ip_network(r) for r in sys.argv[2].split()))' "$ssh" "$RESEAUX_SSH"; then
            attention "Votre poste actuel ($ssh) n'est pas dans ces réseaux : il est ajouté pour ne pas vous couper"
            RESEAUX_SSH="$RESEAUX_SSH $ssh/32"
        fi
    fi

    info "Mise à jour de WireGuard : chaque poste peut prendre lui-même la dernière version sur download.wireguard.com."
    demander OPTION_MAJ "Mettre WireGuard à jour automatiquement (non si un autre outil le fait déjà)" oui v_ouinon
    info "Autres options du script client. Elles changent le comportement des PC : dans le doute, garder « non »."
    demander OPTION_REDEMARRAGE "Redémarrer les postes allumés chaque nuit à 3 h" non v_ouinon
    demander OPTION_REDEMARRAGE_ANCIEN "Redémarrer vers 13 h 30, après avertissement, les postes non redémarrés depuis plusieurs jours" non v_ouinon
    REDEMARRAGE_JOURS=${REDEMARRAGE_JOURS:-7}
    [ "$OPTION_REDEMARRAGE_ANCIEN" = non ] || demander REDEMARRAGE_JOURS "Au bout de combien de jours sans redémarrage" 7 v_jours
    info "Mots de passe de domaine mémorisés par Windows (HKLM\SECURITY\Cache) : ils permettent d'ouvrir une session hors ligne."
    demander OPTION_EFFACEMENT "Les effacer d'un poste qui n'a plus joint le domaine depuis longtemps (vol)" non v_ouinon
    EFFACEMENT_JOURS=${EFFACEMENT_JOURS:-90}
    [ "$OPTION_EFFACEMENT" = non ] || demander EFFACEMENT_JOURS "Au bout de combien de jours sans domaine" 90 v_jours
    enregistrer
}

ligne() {   # colonnes alignées malgré les accents, que printf compte double
    while [ $# -gt 0 ]; do printf '   %s%*s %s\n' "$1" $((34 - ${#1})) '' "$2"; shift 2; done
}
resume() {
    local v
    titre "7/9  Récapitulatif"
    ligne "Domaine" "$AD_DOMAIN ($AD_NETBIOS)" "Contrôleurs" "$AD_DCS" "Site web" "https://$WEB_FQDN/ -> $SERVEUR_IP" \
        "Groupe du monitoring" "$AD_ADMIN_GROUP" "VPN" "$VPN_ENDPOINT, UDP $VPN_PORT, réseau $VPN_PREFIX.0.0/16" \
        "Réseaux joignables" "$RESEAUX_INTERNES" "DNS des postes" "$VPN_DNS" "Adresses de vos sites" "$SITE_PUBLIC_IPS" \
        "Retour des paquets" "$ROUTAGE" "Clé publique sur Internet" "${PUBKEY_URL:-aucune}" "Pare-feu" "$PARE_FEU${RESEAUX_SSH:+, SSH depuis $RESEAUX_SSH}" \
        "Mise à jour auto de WireGuard" "$OPTION_MAJ" "Redémarrage nocturne des postes" "$OPTION_REDEMARRAGE" \
        "Redémarrage des postes oubliés" "$OPTION_REDEMARRAGE_ANCIEN$([ "$OPTION_REDEMARRAGE_ANCIEN" = non ] || echo ", après $REDEMARRAGE_JOURS jours")" \
        "Effacement des identifiants" "$OPTION_EFFACEMENT$([ "$OPTION_EFFACEMENT" = non ] || echo ", après $EFFACEMENT_JOURS jours")"
    for v in $(les_ou); do ligne "Postes de" "${!v}"; done
}

ecrire_fichiers() {   # tout ce qui est écrit sur le serveur, sous $R
    local d f
    install -d -m 700 "$R/etc/wireguard" "$R/etc/wireguard/pare-feu.d"
    install -m 600 "$REPONSES" "$R/etc/wireguard/vpn.conf"
    install -d -m 755 "$R/usr/local/sbin" "$R/etc/systemd/system" "$R/etc/logrotate.d" "$R/etc/cron.d" "$R/etc/sysctl.d" "$R/var/log/wireguard-ad"
    install -m 700 "$ICI/serveur/wireguard-ad" "$R/usr/local/sbin/wireguard-ad"
    if [ ! -s "$R/etc/wireguard/server.key" ]; then
        wg genkey > "$R/etc/wireguard/server.key"
        wg pubkey < "$R/etc/wireguard/server.key" > "$R/etc/wireguard/server.pub"
    fi
    # Relance : remplacer seulement la partie serveur, garder ce qui a été ajouté à la main
    f="$R/etc/wireguard/wg0-base.conf"
    {
        printf '[Interface]\nAddress = %s.0.1/16\nListenPort = %s\nPrivateKey = %s\nMTU = %s\n' "$VPN_PREFIX" "$VPN_PORT" "$(cat "$R/etc/wireguard/server.key")" "$VPN_MTU"
        [ ! -f "$f" ] || awk '/^\[Interface\]/{dans=1; next} /^(#|\[Peer\])/{dans=0} !dans' "$f"
    } > "$f.nouveau"
    chmod 600 "$f.nouveau"; mv "$f.nouveau" "$f"

    rendre "$MODELES/krb5.conf" "$R/etc/krb5.conf"
    rendre "$MODELES/nginx.conf" "$R/etc/nginx/sites-available/wireguard-ad"
    rendre "$MODELES/reseau.nft" "$R/etc/wireguard/reseau.nft" 600
    rendre "$MODELES/pare-feu.nft" "$R/etc/wireguard/pare-feu.nft" 600
    install -d -m 755 "$R/etc/nginx/sites-enabled"
    ln -sfn ../sites-available/wireguard-ad "$R/etc/nginx/sites-enabled/wireguard-ad"
    for f in wireguard-ad-reseau.service wireguard-ad-pare-feu.service wireguard-ad-cles.path wireguard-ad-cles.service wireguard-monitor.service wireguard-stats-collector.service wireguard-stats-collector.timer; do
        install -m 644 "$MODELES/$f" "$R/etc/systemd/system/$f"
    done
    install -m 644 "$MODELES/logrotate" "$R/etc/logrotate.d/wireguard-ad"
    install -m 644 "$MODELES/cron" "$R/etc/cron.d/wireguard-ad"
    echo 'net.ipv4.ip_forward=1' > "$R/etc/sysctl.d/90-wireguard-ad.conf"; chmod 644 "$R/etc/sysctl.d/90-wireguard-ad.conf"
    for d in app templates static/css static/js; do
        install -d -m 755 "$R/opt/wireguard-monitor/$d"
        install -m 644 "$ICI/serveur/monitoring/$d"/*.* "$R/opt/wireguard-monitor/$d/"
    done
    install -d -m 700 "$R/opt/wireguard-monitor/data"
    # Script à déployer par GPO
    rendre "$ICI/client/Install-WireGuardAD.ps1" "${R:-$TRAVAIL}/Install-WireGuardAD.ps1" 644 windows
}

etape_installation() {
    titre "8/9  Installation"
    local compte
    install -d -m 700 /etc/wireguard
    install -m 600 "$KEYTAB_AD" /etc/wireguard/ad-sync.keytab
    install -m 644 "$CA" /etc/wireguard/autorite-ad.pem
    install -m 640 -g www-data "$TRAVAIL/wgweb.keytab" /etc/nginx/wireguard-http.keytab
    install -m 600 "$TRAVAIL/web.key" "/etc/ssl/private/$WEB_FQDN.key"
    # Certificat suivi des autorités intermédiaires, sans la racine
    { cat "$TRAVAIL/serveur.pem"; intermediaires "$CA"; } > "/etc/ssl/certs/$WEB_FQDN.crt"; chmod 644 "/etc/ssl/certs/$WEB_FQDN.crt"
    ecrire_fichiers
    ok "Fichiers en place"

    sysctl -q -p /etc/sysctl.d/90-wireguard-ad.conf
    # Page d'accueil de Debian (port 80), inutile ici
    [ "$(readlink /etc/nginx/sites-enabled/default)" != /etc/nginx/sites-available/default ] || rm -f /etc/nginx/sites-enabled/default
    nginx -t 2>/dev/null || { nginx -t; stop "configuration nginx refusée"; }
    systemctl daemon-reload
    nft -c -f /etc/wireguard/reseau.nft || stop "règles du trafic VPN refusées"
    systemctl enable --quiet wireguard-ad-reseau
    systemctl restart wireguard-ad-reseau
    # Remis au démarrage après confirmation seulement : sinon, un redémarrage activerait des règles jamais confirmées
    systemctl disable --quiet --now wireguard-ad-pare-feu 2>/dev/null || true
    [ "$PARE_FEU" = non ] || activer_pare_feu

    info "Première synchronisation avec l'AD..."
    /usr/local/sbin/wireguard-ad sync 2>&1 | sed 's/^/     /'
    systemctl restart wg-quick@wg0
    systemctl enable --quiet nginx wireguard-ad-cles.path wireguard-monitor wireguard-stats-collector.timer cron
    systemctl restart nginx wireguard-ad-cles.path wireguard-monitor wireguard-stats-collector.timer
    ok "Services démarrés"
}
intermediaires() {
    python3 - "$1" <<'PY'
import re, subprocess, sys
for pem in re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----\n?', open(sys.argv[1]).read(), re.S):
    noms = subprocess.run(['openssl', 'x509', '-noout', '-subject', '-issuer'], input=pem, capture_output=True, text=True).stdout.splitlines()
    if noms[0].split('=', 1)[1] != noms[1].split('=', 1)[1]: print(pem.strip())
PY
}
activer_pare_feu() {
    nft -c -f /etc/wireguard/pare-feu.nft || stop "règles de pare-feu refusées"
    # Retour arrière automatique si la connexion est perdue
    systemctl stop wireguard-ad-secours.timer 2>/dev/null || true
    systemctl reset-failed wireguard-ad-secours.service 2>/dev/null || true
    systemd-run --quiet --on-active=90 --timer-property=AccuracySec=1s --unit=wireguard-ad-secours /usr/sbin/nft delete table inet wireguard_ad
    nft -f /etc/wireguard/pare-feu.nft
    attention "Pare-feu actif. Sans réponse d'ici 90 secondes, il est retiré automatiquement."
    if confirmer "Pouvez-vous ouvrir une NOUVELLE connexion SSH vers ce serveur ?" n; then
        systemctl stop wireguard-ad-secours.timer
        nft list table inet wireguard_ad > /dev/null 2>&1 || nft -f /etc/wireguard/pare-feu.nft
        systemctl enable --quiet wireguard-ad-pare-feu
        systemctl restart wireguard-ad-pare-feu
        ok "Pare-feu conservé et activé au démarrage"
    else
        nft delete table inet wireguard_ad 2>/dev/null || true
        systemctl stop wireguard-ad-secours.timer 2>/dev/null || true
        attention "Pare-feu retiré, sans effet sur le VPN. Corriger les réseaux SSH et relancer install.sh, ou protéger le serveur autrement."
    fi
}

verifier() {
    local faute=0 s dc n p code depot jours fin cc
    ctrl() { if "${@:2}" > /dev/null 2>&1; then ok "$1"; else echec "$1"; faute=1; fi; }
    for s in wg-quick@wg0 nginx wireguard-ad-cles.path wireguard-monitor wireguard-stats-collector.timer cron; do ctrl "Service $s actif" systemctl is-active --quiet "$s"; done
    ctrl "Le VPN écoute sur le port UDP $VPN_PORT" test "$(wg show wg0 listen-port 2>/dev/null)" = "$VPN_PORT"
    ctrl "Routage IPv4 activé" test "$(sysctl -n net.ipv4.ip_forward)" = 1
    ctrl "$WEB_FQDN mène à ce serveur" test "$(dig +short A "$WEB_FQDN" | tail -n 1)" = "$SERVEUR_IP"
    KEYTAB_AD=/etc/wireguard/ad-sync.keytab; CA=/etc/wireguard/autorite-ad.pem
    for dc in $AD_DCS; do DC_TEST=$dc; ctrl "AD lisible par $dc" ldap -b '' -s base defaultNamingContext; done; DC_TEST=""
    n=$(grep -c . /etc/wireguard/ad-clients.txt || true); p=$(find /var/lib/wireguard-web -type f -name '*.conf' | wc -l)
    ctrl "$n poste(s) dans l'AD, $p avec une clé de ce mois-ci" test "$n" -gt 0
    p=(--silent --output /dev/null --max-time 15 --cacert "$CA" --resolve "$WEB_FQDN:443:127.0.0.1" --write-out '%{http_code}')
    code=$(curl "${p[@]}" "https://$WEB_FQDN/wireguard-config" || true)
    ctrl "Configuration refusée sans authentification (401, reçu $code)" test "$code" = 401
    # Kerberos de bout en bout : le compte de service est reconnu, mais ce n'est pas un poste, donc 404
    cc=$(mktemp)
    if KRB5CCNAME="FILE:$cc" kinit -k -t "$KEYTAB_AD" "$AD_SERVICE@$AD_REALM" 2>/dev/null; then
        code=$(KRB5CCNAME="FILE:$cc" curl "${p[@]}" --negotiate -u : "https://$WEB_FQDN/wireguard-config" || true)
        depot=$(KRB5CCNAME="FILE:$cc" curl "${p[@]}" --negotiate -u : -X PUT -d essai "https://$WEB_FQDN/wireguard-key" || true)
    else code=kinit depot=kinit; fi
    rm -f "${cc:?}"
    ctrl "Authentification Kerberos fonctionnelle (404 attendu pour un compte qui n'est pas un poste, reçu $code)" test "$code" = 404
    ctrl "Dépôt de clé réservé aux postes (409 attendu pour ce compte, reçu $depot)" test "$depot" = 409
    code=$(curl "${p[@]}" "https://$WEB_FQDN/" || true)
    ctrl "Monitoring protégé par mot de passe (401, reçu $code)" test "$code" = 401
    fin=$(openssl x509 -in "/etc/ssl/certs/$WEB_FQDN.crt" -noout -enddate | cut -d= -f2); jours=$((($(date -d "$fin" +%s) - $(date +%s)) / 86400))
    ctrl "Certificat web valable encore $jours jours (jusqu'au $(date -d "$fin" +%d/%m/%Y))" test "$jours" -gt 30
    ctrl "Règles du trafic VPN actives (réseaux autorisés$([ "$ROUTAGE" != nat ] || echo ", NAT"))" nft list table inet wireguard_ad_reseau
    if [ "$PARE_FEU" = oui ]; then ctrl "Pare-feu actif" nft list table inet wireguard_ad; fi
    [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = yes ] || attention "Horloge non synchronisée"
    return $faute
}

etape_fin() {
    titre "9/9  Contrôle"
    if verifier; then ok "Le serveur est prêt"; else attention "Points à corriger ci-dessus, puis : ./install.sh --verifier"; fi
    install -m 644 -o "$COMPTE_ECHANGE" "$TRAVAIL/Install-WireGuardAD.ps1" "$ECHANGE/Install-WireGuardAD.ps1"
    cat <<FIN

   ${G}Il reste à faire :${N}
     1. Sur le routeur Internet : rediriger le port UDP $VPN_PORT vers $SERVEUR_IP (UDP seulement).$([ "$ROUTAGE" = nat ] || printf '\n        Sur le routeur interne : route %s.0.0/16 vers %s.' "$VPN_PREFIX" "$SERVEUR_IP")
     2. Ajouter les administrateurs du VPN au groupe du monitoring, puis ouvrir https://$WEB_FQDN/
     3. Déployer par GPO le script de démarrage $ECHANGE/Install-WireGuardAD.ps1,
        avec à côté l'installeur officiel wireguard-amd64-<version>.msi (https://download.wireguard.com/windows-client/).
        $([ "$OPTION_MAJ" = non ] || printf 'Ce MSI ne sert qu%sà la première installation : les postes se mettent ensuite à jour seuls.\n        ' "'")Commencer par un ou deux postes pilotes : détails dans LISEZMOI.md.
     4. Sauvegarder /etc/wireguard dans un endroit chiffré : il contient la clé privée du serveur.

   Commandes utiles : wireguard-ad liste, wireguard-ad sync, $ICI/install.sh --verifier
FIN
}

#------------------------------------------------------------------ déroulement
charger() { # shellcheck disable=SC1090
    [ ! -f "$1" ] || . "$1"; }
case "${1:-}" in
    --verifier)
        [ "$(id -u)" -eq 0 ] || stop "à lancer en root"
        [ -f /etc/wireguard/vpn.conf ] || stop "ce serveur n'a pas été installé avec ce kit"
        charger /etc/wireguard/vpn.conf
        verifier && exit 0 || exit 1 ;;
    --apercu)
        R=$(realpath -m "${2:?indiquer un dossier}")
        [ -f "$REPONSES" ] || stop "$REPONSES est absent"
        [ ! -e "$R" ] || [ -z "$(ls -A "$R")" ] || stop "$R n'est pas vide"
        charger "$REPONSES"; ECHANGE_SCP="root@$SERVEUR_IP:/root/wireguard-ad-echange/"
        ecrire_fichiers
        rendre "$ICI/ad/Preparer-AD.ps1" "$R/Preparer-AD.ps1" 600 windows
        ok "Fichiers écrits dans $R" ;;
    "")
        [ "$(id -u)" -eq 0 ] || stop "à lancer en root (sudo ./install.sh)"
        install -d -m 700 "$TRAVAIL"
        charger "$REPONSES"
        cat <<FIN
${G}Installation d'un serveur VPN WireGuard relié à Active Directory${N}
Valeur proposée entre crochets : Entrée pour l'accepter. Ctrl+C pour arrêter ; relancer reprend avec les réponses données.
Rien n'est modifié sur les services avant l'étape 8, sauf l'installation des paquets et /etc/krb5.conf.
FIN
        etape_controles
        etape_paquets
        etape_domaine
        etape_echange
        etape_ad
        etape_reseau
        resume
        confirmer "Installer avec ces réglages ?" || { info "Relancer ./install.sh pour corriger."; exit 0; }
        etape_installation
        etape_fin ;;
    *)
        sed -n '3,9s/^# \{0,1\}//p' "$0"; exit 1 ;;
esac

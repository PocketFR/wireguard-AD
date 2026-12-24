#!/usr/bin/env python3
"""
Interface web de monitoring et de gestion WireGuard
Affiche les clients connectés, stats de bande passante et historiques.
La page Gestion lance wireguard-ad (accès fixes, synchronisation, clé du serveur).
"""

from flask import Flask, abort, render_template, jsonify, request
import subprocess
import sqlite3
import re
from datetime import datetime, timedelta
import json
import math
import os
import glob
import gzip
import hashlib
import hmac
import shlex
import threading
import time
import unicodedata
from flask_httpauth import HTTPBasicAuth

app = Flask(__name__,
            template_folder='../templates',
            static_folder='../static')

auth = HTTPBasicAuth()

# Accès réservé aux comptes AD actifs, membres (directs ou par un sous-groupe) de ce groupe.
# Le mot de passe saisi est vérifié par un DC en LDAPS ; il n'est ni stocké, ni journalisé.
CONFIG_FILE = "/etc/wireguard/vpn.conf"

def load_config():
    """Lire les réglages écrits par install.sh (NOM='valeur')"""
    config = {}
    with open(CONFIG_FILE, encoding='utf-8') as f:
        for line in f:
            name, separator, value = line.strip().partition('=')
            if separator and not name.startswith('#'):
                config[name] = ''.join(shlex.split(value))
    return config

CONFIG = load_config()
AD_LDAP_URI = ' '.join(f'ldaps://{dc}' for dc in CONFIG['AD_DCS'].split())
AD_CA_CERT = "/etc/wireguard/autorite-ad.pem"
AD_NETBIOS = CONFIG['AD_NETBIOS']
AD_DOMAIN = CONFIG['AD_DOMAIN']
AD_REALM = CONFIG['AD_REALM']
AD_BASE_DN = CONFIG['AD_BASE_DN']
AD_GROUP_DN = CONFIG['AD_ADMIN_GROUP']

def ldap_escape(value):
    """Protéger les caractères spéciaux d'un filtre LDAP"""
    return re.sub(r'[\\*()\0]', lambda c: f'\\{ord(c.group()):02x}', value)

AD_USER_FILTER = ("(&(objectClass=user)(sAMAccountName=%s)"
                  "(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
                  "(memberOf:1.2.840.113556.1.4.1941:=%s))")
# Sans caractère spécial LDAP : le nom est inséré tel quel dans le filtre
AD_USERNAME_PATTERN = re.compile(r'[a-z0-9._-]{1,64}')

AUTH_CACHE_SECONDS = 300    # délai maximal de prise en compte d'un retrait du groupe
AUTH_MAX_FAILURES = 3       # rester sous le seuil de verrouillage des comptes du domaine
AUTH_FAILURE_WINDOW = 1800

_auth_lock = threading.Lock()
_auth_secret = os.urandom(32)
_auth_cache = {}     # {(utilisateur, empreinte du mot de passe): (autorisé, expiration)}
_auth_failures = {}  # {utilisateur: [instants des mots de passe refusés]}

def check_ad_user(username, password):
    """Vérifier un compte auprès de l'AD. Retourne 'ok', 'password', 'group' ou 'error'"""
    env = dict(os.environ, LDAPTLS_CACERT=AD_CA_CERT, LDAPTLS_REQCERT='demand')
    try:
        # Mot de passe transmis par l'entrée standard, donc invisible dans la liste des processus
        result = subprocess.run(
            ['ldapsearch', '-x', '-H', AD_LDAP_URI, '-o', 'nettimeout=5', '-l', '10',
             '-D', AD_NETBIOS + '\\' + username, '-y', '/dev/stdin', '-b', AD_BASE_DN, '-LLL',
             AD_USER_FILTER % (username, ldap_escape(AD_GROUP_DN)), 'sAMAccountName'],
            input=password.encode('utf-8'), capture_output=True, env=env, timeout=20)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"Erreur LDAPS: {type(e).__name__}", flush=True)
        return 'error'
    if result.returncode == 49:  # identifiants refusés, compte désactivé ou verrouillé
        return 'password'
    if result.returncode != 0:
        cause = result.stderr.decode('utf-8', 'replace').strip().replace('\n', ' ')
        print(f"Erreur LDAPS: ldapsearch code {result.returncode}: {cause}", flush=True)
        return 'error'
    found = re.search(rb'^sAMAccountName: (.+)$', result.stdout, re.MULTILINE)
    if found and found.group(1).decode('utf-8', 'replace').strip().lower() == username:
        return 'ok'
    return 'group'

@auth.verify_password
def verify_password(username, password):
    # Accepter aussi DOMAINE\nom et nom@domaine
    username = (username or '').strip().lower()
    username = username.removeprefix(AD_NETBIOS.lower() + '\\').removesuffix('@' + AD_DOMAIN.lower())
    # Un mot de passe vide serait accepté par LDAP comme une connexion anonyme
    if not password or not AD_USERNAME_PATTERN.fullmatch(username):
        return None

    key = (username, hmac.new(_auth_secret, password.encode('utf-8'), hashlib.sha256).digest())
    client = request.headers.get('X-Real-IP', request.remote_addr)
    with _auth_lock:
        now = time.monotonic()
        for old in [k for k, (_, expires) in _auth_cache.items() if expires <= now]:
            del _auth_cache[old]
        if key in _auth_cache:
            return username if _auth_cache[key][0] else None

        failures = [t for t in _auth_failures.get(username, []) if now - t < AUTH_FAILURE_WINDOW]
        if len(failures) >= AUTH_MAX_FAILURES:
            print(f"Connexion refusée: {username} depuis {client} (trop d'échecs)", flush=True)
            return None

        status = check_ad_user(username, password)
        if status == 'ok':
            _auth_failures.pop(username, None)
            _auth_cache[key] = (True, now + AUTH_CACHE_SECONDS)
            return username
        if status == 'password':
            # Ne pas représenter le même mot de passe à l'AD (page restée ouverte)
            _auth_failures[username] = failures + [now]
            _auth_cache[key] = (False, now + AUTH_FAILURE_WINDOW)
        elif status == 'group':
            _auth_cache[key] = (False, now + AUTH_CACHE_SECONDS)
        print(f"Connexion refusée: {username} depuis {client} ({status})", flush=True)
        return None

WG_INTERFACE = "wg0"
DB_PATH = "/opt/wireguard-monitor/data/stats.db"
CLIENTS_MAPPING = "/etc/wireguard/clients/ip_assignments.txt"
FIXED_DIR = "/etc/wireguard/fixed.d"  # accès fixes : un fichier par accès
SERVER_PUBLIC_KEY = "/etc/wireguard/server.pub"
CLIENTS_DIR = "/etc/wireguard/clients"
NGINX_KERBEROS_LOG = "/var/log/wireguard-ad/kerberos.log"

def init_db():
    """Initialiser la base de données SQLite"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Trafic par minute, pour les graphiques.
    # global_traffic : une ligne par relevé ; client_traffic : seulement les postes actifs.
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS global_traffic (
            timestamp DATETIME PRIMARY KEY,
            seconds REAL,
            rx INTEGER,
            tx INTEGER,
            online_count INTEGER
        ) WITHOUT ROWID
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS client_traffic (
            public_key TEXT,
            timestamp DATETIME,
            rx INTEGER,
            tx INTEGER,
            PRIMARY KEY (public_key, timestamp)
        ) WITHOUT ROWID
    ''')

    conn.commit()
    conn.close()

# Au-delà, les relevés sont regroupés (moyenne) : 6 minutes par point sur 7 jours
MAX_CHART_POINTS = 2000

def build_traffic_series(start_time, end_time, public_key=None):
    """Trafic sur une période, au total ou pour un poste, prêt pour les graphiques"""
    conn = sqlite3.connect(DB_PATH)
    period = (start_time, end_time)
    rows = conn.execute('''
        SELECT timestamp, seconds, rx, tx, online_count
        FROM global_traffic
        WHERE timestamp >= ? AND timestamp <= ?
        ORDER BY timestamp ASC
    ''', period).fetchall()

    if public_key is not None:
        # Une minute absente de client_traffic est une minute sans trafic
        traffic = {row[0]: (row[1], row[2]) for row in conn.execute('''
            SELECT timestamp, rx, tx
            FROM client_traffic
            WHERE public_key = ? AND timestamp >= ? AND timestamp <= ?
        ''', (public_key,) + period)}
        rows = [(ts, seconds) + traffic.get(ts, (0, 0)) + (None,) for ts, seconds, *_ in rows]
    conn.close()

    data = []
    step = max(1, math.ceil(len(rows) / MAX_CHART_POINTS))
    for i in range(0, len(rows), step):
        group = rows[i:i + step]
        seconds = sum(row[1] for row in group)
        rx = sum(row[2] for row in group)
        tx = sum(row[3] for row in group)
        point = {
            'timestamp': group[-1][0],
            'rx_bitrate': rx * 8 / seconds if seconds > 0 else 0,
            'tx_bitrate': tx * 8 / seconds if seconds > 0 else 0,
            'rx_bytes': rx,
            'tx_bytes': tx,
            'time_diff': seconds
        }
        if public_key is None:
            point['online_count'] = max(row[4] for row in group)
        data.append(point)
    return data

def load_clients_mapping():
    """Charger le mapping IP -> (nom de client, mois)"""
    mapping = {}
    try:
        with open(CLIENTS_MAPPING, 'r') as f:
            for line in f:
                line = line.strip()
                if line and ':' in line:
                    parts = line.split(':', 2)  # 3 champs: name:month:ip
                    if len(parts) == 3:
                        name, month, ip = parts
                        mapping[ip] = {
                            'name': name,
                            'month': month
                        }
    except FileNotFoundError:
        pass
    return mapping

def load_fixed_access():
    """Accès fixes : nom, adresse, clé publique, auteur et date de création"""
    fields = {'# Créé par': 'created_by', '# Créé le': 'created_at',
              'AllowedIPs': 'client_ip', 'PublicKey': 'public_key'}
    access = []
    for path in sorted(glob.glob(os.path.join(FIXED_DIR, "*.conf")), key=str.lower):
        item = {'name': os.path.basename(path)[:-5], **dict.fromkeys(fields.values(), '')}
        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    label, _, value = line.partition(':' if line.startswith('#') else '=')
                    if label.strip() in fields:
                        item[fields[label.strip()]] = value.strip()
        except FileNotFoundError:
            continue  # supprimé entre-temps
        item['client_ip'] = item['client_ip'].split('/')[0]
        access.append(item)
    return access

def load_fixed_peer_names():
    """Noms des accès fixes : {adresse: nom}"""
    return {item['client_ip']: item['name'] for item in load_fixed_access()}

# Cache des journaux de téléchargement déjà analysés.
# Clé : (inode, taille, date de modification), donc une archive simplement renommée
# par logrotate n'est pas relue, et un fichier modifié (journal du jour) l'est toujours.
_download_log_cache = {}
_download_log_lock = threading.Lock()

# Format: IP - PC01$@DOMAINE [date] "GET /wireguard-config HTTP/1.1" status ...
KERBEROS_LOG_PATTERN = re.compile(
    r'(\S+) - ([^\s$]+)\$@' + re.escape(AD_REALM) + r' \[([^\]]+)\] "GET /wireguard-config [^"]*" (\d+)'
)

def _parse_download_log(log_file):
    """Analyser un seul fichier de log. Retourne (téléchargements, lecture complète).

    Clé : (NOM DU POSTE, mois).
    """
    downloads = {}
    try:
        opener = gzip.open if log_file.endswith('.gz') else open
        with opener(log_file, 'rt', encoding='utf-8') as file_handle:
            for line in file_handle:
                match = KERBEROS_LOG_PATTERN.search(line)
                if not match:
                    continue
                ip, machine, timestamp_str, status = match.groups()

                # Ne garder que les téléchargements réussis (status 200)
                if status != '200':
                    continue
                try:
                    # Format: 26/Nov/2025:10:57:52 +0100
                    timestamp = datetime.strptime(timestamp_str.split()[0], '%d/%b/%Y:%H:%M:%S')
                except Exception:
                    continue

                # Le serveur ne sert que la configuration du mois en cours
                key = (machine.upper(), timestamp.strftime('%Y-%m'))

                info = downloads.get(key)
                if info is None:
                    downloads[key] = {'last_download': timestamp, 'count': 1, 'ip': ip}
                else:
                    info['count'] += 1
                    if timestamp > info['last_download']:
                        info['last_download'] = timestamp
                        info['ip'] = ip
    except FileNotFoundError:
        return downloads, False
    except Exception as e:
        print(f"Erreur lors de la lecture de {log_file}: {e}")
        return downloads, False
    return downloads, True

def parse_nginx_downloads():
    """Parser les logs nginx pour extraire les téléchargements de configurations"""
    downloads = {}  # {(POSTE, mois): {'last_download': datetime, 'count': int, 'ip': str}}

    try:
        # Fichier principal puis fichiers rotationnés (.log.1, .log.2.gz, ...)
        def rotation_number(path):
            suffix = path.split('.log.', 1)[-1].replace('.gz', '')
            return int(suffix) if suffix.isdigit() else 999

        log_files = [NGINX_KERBEROS_LOG]
        log_files.extend(sorted(glob.glob(f"{NGINX_KERBEROS_LOG}.*"), key=rotation_number))

        with _download_log_lock:
            seen_keys = set()
            for log_file in log_files:
                try:
                    st = os.stat(log_file)
                except FileNotFoundError:
                    continue
                key = (st.st_ino, st.st_size, st.st_mtime_ns)
                if key in seen_keys:
                    continue  # fichier renommé par logrotate pendant la lecture
                seen_keys.add(key)

                file_downloads = _download_log_cache.get(key)
                if file_downloads is None:
                    file_downloads, complete = _parse_download_log(log_file)
                    if complete:
                        _download_log_cache[key] = file_downloads

                # Fusionner sans modifier les données en cache
                for host_month, info in file_downloads.items():
                    merged = downloads.get(host_month)
                    if merged is None:
                        downloads[host_month] = dict(info)
                    else:
                        merged['count'] += info['count']
                        if info['last_download'] > merged['last_download']:
                            merged['last_download'] = info['last_download']
                            merged['ip'] = info['ip']

            # Oublier les fichiers disparus ou modifiés
            for key in list(_download_log_cache):
                if key not in seen_keys:
                    del _download_log_cache[key]

    except Exception as e:
        print(f"Erreur lors du parsing des logs nginx: {e}")

    return downloads

def load_client_months():
    """Lister les (client, mois) ayant une configuration sur le serveur"""
    pattern = os.path.join(CLIENTS_DIR, "*", "20[0-9][0-9]-[0-9][0-9]")
    return {tuple(path.split(os.sep)[-2:]) for path in glob.glob(pattern)}

def get_deployment_status():
    """Obtenir le statut de déploiement pour chaque (client, mois)"""
    downloads = parse_nginx_downloads()

    deployment_status = {}

    for client_name, month in load_client_months():
        info = downloads.get((client_name.upper(), month))
        deployment_status[(client_name, month)] = {
            'deployed': info is not None,
            'last_download': info['last_download'].isoformat() if info else None,
            'download_count': info['count'] if info else 0,
            'last_ip': info['ip'] if info else None
        }

    return deployment_status

def parse_wg_show():
    """Parser la sortie de 'wg show' pour récupérer les stats en temps réel"""
    try:
        result = subprocess.run(['wg', 'show', WG_INTERFACE, 'dump'],
                              capture_output=True, text=True, check=True)

        lines = result.stdout.strip().split('\n')
        if len(lines) < 2:
            return []

        # Skip header line
        peers = []
        clients_mapping = load_clients_mapping()

        for line in lines[1:]:
            parts = line.split('\t')
            if len(parts) >= 8:
                public_key = parts[0]
                # preshared_key = parts[1]  # Pas utilisé
                endpoint = parts[2] if parts[2] != '(none)' else 'Non connecté'
                allowed_ips = parts[3]
                last_handshake = int(parts[4]) if parts[4] != '0' else 0
                transfer_rx = int(parts[5])
                transfer_tx = int(parts[6])
                # persistent_keepalive = parts[7]  # Pas utilisé

                # Extraire l'IP du client depuis allowed_ips
                client_ip = allowed_ips.split('/')[0] if '/' in allowed_ips else allowed_ips
                client_info = clients_mapping.get(client_ip, {'name': f"Unknown ({client_ip})", 'month': 'N/A'})
                client_name = client_info['name']
                client_month = client_info['month']

                # Calculer le temps depuis le dernier handshake
                # last_handshake contient un timestamp Unix absolu
                if last_handshake > 0:
                    last_seen = datetime.fromtimestamp(last_handshake)
                    # Considéré en ligne si handshake dans les 3 dernières minutes
                    time_since_handshake = datetime.now().timestamp() - last_handshake
                    is_online = time_since_handshake < 180
                else:
                    last_seen = None
                    is_online = False

                peers.append({
                    'client_name': client_name,
                    'client_ip': client_ip,
                    'month': client_month,
                    'public_key': public_key,
                    'endpoint': endpoint,
                    'transfer_rx': transfer_rx,
                    'transfer_tx': transfer_tx,
                    'last_handshake': last_handshake,
                    'last_seen': last_seen.isoformat() if last_seen else None,
                    'is_online': is_online
                })

        # Retourner tous les peers sans fusion (un peer par configuration mensuelle)
        return peers
    except subprocess.CalledProcessError as e:
        print(f"Erreur lors de l'exécution de 'wg show': {e}")
        return []
    except Exception as e:
        print(f"Erreur lors du parsing: {e}")
        return []

def format_bytes(bytes_value):
    """Formater les octets en unités lisibles"""
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if bytes_value < 1024.0:
            return f"{bytes_value:.2f} {unit}"
        bytes_value /= 1024.0
    return f"{bytes_value:.2f} PB"

@app.route('/')
@auth.login_required
def index():
    """Page d'accueil avec la liste des clients"""
    return render_template('index.html')

@app.route('/logs')
@auth.login_required
def logs():
    """Page des logs de connexion"""
    return render_template('logs.html')

@app.route('/api/peers')
@auth.login_required
def get_peers():
    """API pour récupérer la liste des peers en temps réel"""
    peers = parse_wg_show()

    # Récupérer le statut de déploiement
    deployment_status = get_deployment_status()
    fixed_names = load_fixed_peer_names()

    # Enrichir avec des informations formatées et le statut de déploiement
    for peer in peers:
        peer['transfer_rx_formatted'] = format_bytes(peer['transfer_rx'])
        peer['transfer_tx_formatted'] = format_bytes(peer['transfer_tx'])
        peer['total_transfer'] = peer['transfer_rx'] + peer['transfer_tx']
        peer['total_transfer_formatted'] = format_bytes(peer['total_transfer'])

        peer['display_name'] = fixed_names.get(peer['client_ip'])

        # Ajouter le statut de déploiement
        client_name = peer['client_name']
        client_month = peer['month']
        deployment_key = (client_name, client_month)
        if deployment_key in deployment_status:
            peer['deployment'] = deployment_status[deployment_key]
        else:
            # Accès fixe, sans configuration distribuée
            peer['deployment'] = {
                'deployed': None,  # Statut inconnu
                'last_download': None,
                'download_count': 0,
                'last_ip': None
            }

    return jsonify({
        'success': True,
        'peers': peers,
        'timestamp': datetime.now().isoformat()
    })

@app.route('/api/stats/<client_name>/<path:public_key>')
@auth.login_required
def get_client_stats(client_name, public_key):
    """API pour récupérer l'historique d'un client par public_key"""
    period = request.args.get('period', '24h')
    custom_start = request.args.get('start_time', None)
    custom_end = request.args.get('end_time', None)

    # Déterminer la période
    if custom_start and custom_end:
        # Période personnalisée - convertir UTC en heure locale
        try:
            # Les dates viennent en UTC, il faut les convertir en heure locale pour la DB
            start_dt = datetime.fromisoformat(custom_start.replace('Z', '+00:00'))
            end_dt = datetime.fromisoformat(custom_end.replace('Z', '+00:00'))
            start_time = start_dt.astimezone().replace(tzinfo=None)
            end_time = end_dt.astimezone().replace(tzinfo=None)
        except ValueError:
            return jsonify({'success': False, 'error': 'Format de date invalide'}), 400
    else:
        # Périodes prédéfinies
        end_time = datetime.now()
        if period == '6h':
            start_time = datetime.now() - timedelta(hours=6)
        elif period == '12h':
            start_time = datetime.now() - timedelta(hours=12)
        elif period == '24h':
            start_time = datetime.now() - timedelta(hours=24)
        elif period == '7d':
            start_time = datetime.now() - timedelta(days=7)
        elif period == '30d':
            start_time = datetime.now() - timedelta(days=30)
        else:
            start_time = datetime.now() - timedelta(hours=24)

    data = build_traffic_series(start_time, end_time, public_key)

    return jsonify({
        'success': True,
        'client_name': client_name,
        'public_key': public_key,
        'period': period,
        'data': data
    })

@app.route('/api/summary')
@auth.login_required
def get_summary():
    """API pour récupérer un résumé global"""
    peers = parse_wg_show()

    total_rx = sum(p['transfer_rx'] for p in peers)
    total_tx = sum(p['transfer_tx'] for p in peers)
    online_count = sum(1 for p in peers if p['is_online'])
    total_count = len(peers)

    return jsonify({
        'success': True,
        'summary': {
            'total_clients': total_count,
            'online_clients': online_count,
            'offline_clients': total_count - online_count,
            'total_rx': total_rx,
            'total_tx': total_tx,
            'total_transfer': total_rx + total_tx,
            'total_rx_formatted': format_bytes(total_rx),
            'total_tx_formatted': format_bytes(total_tx),
            'total_transfer_formatted': format_bytes(total_rx + total_tx)
        }
    })

@app.route('/api/clients')
@auth.login_required
def get_clients():
    """API pour récupérer la liste des clients uniques"""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.execute('''
        SELECT DISTINCT client_name
        FROM connection_logs
        ORDER BY client_name ASC
    ''')

    rows = cursor.fetchall()
    conn.close()

    clients = [row[0] for row in rows]

    return jsonify({
        'success': True,
        'clients': clients
    })

@app.route('/api/connection_logs')
@auth.login_required
def get_connection_logs():
    """API pour récupérer les logs de connexion/déconnexion"""
    limit = request.args.get('limit', '100', type=int)
    client_name = request.args.get('client', None)
    start_date = request.args.get('start_date', None)
    end_date = request.args.get('end_date', None)

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    # Construire la requête SQL dynamiquement selon les filtres
    query = '''
        SELECT timestamp, client_name, client_ip, endpoint, event_type, month
        FROM connection_logs
        WHERE 1=1
    '''
    params = []

    # Filtre par client
    if client_name:
        query += ' AND client_name = ?'
        params.append(client_name)

    # Filtre par date de début (convertir UTC en local)
    if start_date:
        # Convertir de UTC à l'heure locale pour la comparaison
        start_dt = datetime.fromisoformat(start_date.replace('Z', '+00:00'))
        local_start = start_dt.astimezone().replace(tzinfo=None).isoformat(sep=' ')
        query += ' AND timestamp >= ?'
        params.append(local_start)

    # Filtre par date de fin (convertir UTC en local)
    if end_date:
        # Convertir de UTC à l'heure locale pour la comparaison
        end_dt = datetime.fromisoformat(end_date.replace('Z', '+00:00'))
        local_end = end_dt.astimezone().replace(tzinfo=None).isoformat(sep=' ')
        query += ' AND timestamp <= ?'
        params.append(local_end)

    query += ' ORDER BY timestamp DESC LIMIT ?'
    params.append(limit)

    cursor.execute(query, tuple(params))

    rows = cursor.fetchall()
    conn.close()

    fixed_names = load_fixed_peer_names()
    logs = []
    for row in rows:
        logs.append({
            'display_name': fixed_names.get(row[2]),
            'timestamp': row[0],
            'client_name': row[1],
            'client_ip': row[2],
            'endpoint': row[3],
            'event_type': row[4],
            'month': row[5] if len(row) > 5 else 'N/A'
        })

    return jsonify({
        'success': True,
        'logs': logs,
        'count': len(logs)
    })

@app.route('/api/global_stats')
@auth.login_required
def get_global_stats():
    """API pour récupérer les statistiques globales agrégées"""
    period = request.args.get('period', '24h')
    custom_start = request.args.get('start_time', None)
    custom_end = request.args.get('end_time', None)

    # Déterminer la période
    if custom_start and custom_end:
        # Période personnalisée - convertir UTC en heure locale
        try:
            # Les dates viennent en UTC, il faut les convertir en heure locale pour la DB
            start_dt = datetime.fromisoformat(custom_start.replace('Z', '+00:00'))
            end_dt = datetime.fromisoformat(custom_end.replace('Z', '+00:00'))
            start_time = start_dt.astimezone().replace(tzinfo=None)
            end_time = end_dt.astimezone().replace(tzinfo=None)
        except ValueError:
            return jsonify({'success': False, 'error': 'Format de date invalide'}), 400
    else:
        # Périodes prédéfinies
        end_time = datetime.now()
        if period == '6h':
            start_time = datetime.now() - timedelta(hours=6)
        elif period == '12h':
            start_time = datetime.now() - timedelta(hours=12)
        elif period == '24h':
            start_time = datetime.now() - timedelta(hours=24)
        elif period == '7d':
            start_time = datetime.now() - timedelta(days=7)
        elif period == '30d':
            start_time = datetime.now() - timedelta(days=30)
        else:
            start_time = datetime.now() - timedelta(hours=24)

    data = build_traffic_series(start_time, end_time)

    return jsonify({
        'success': True,
        'period': period,
        'data': data
    })

# ---------- Gestion ----------

MANAGE_SCRIPT = "/usr/local/sbin/wireguard-ad"
MANAGE_LOG = "/var/log/wireguard-ad/gestion.log"
FIXED_LOG = "/var/log/wireguard-ad/acces-fixes.log"
# Synchronisation et changement de clé : service temporaire, indépendant de cette page et du
# monitoring. Son nom fixe empêche d'en lancer deux à la fois.
OPERATION_UNIT = "wireguard-ad-gestion.service"
FIXED_NAME_PATTERN = re.compile(r"[^\W_][\w .'’-]{0,39}")

def manage_data():
    """Contrôler une demande de modification, puis retourner ses données.

    Le navigateur joint le mot de passe à toute requête vers ce site : sans ce contrôle,
    une page d'un autre site pourrait déclencher une action à l'insu de l'utilisateur.
    """
    origin = f"{request.headers.get('X-Forwarded-Proto', request.scheme)}://{request.host}"
    data = request.get_json(silent=True) if request.is_json else None
    if request.headers.get('Origin') != origin or not isinstance(data, dict):
        abort(403)
    return data

def manage_author():
    return f"{auth.current_user()} (web)"

def manage_error(message, status=400):
    return jsonify({'success': False, 'error': message}), status

def run_manage(command, name):
    """Lancer le script de gestion pour un accès fixe. Retourne (sortie, message d'erreur).

    La sortie de « ajouter » contient une clé privée : ne jamais l'écrire dans un journal.
    """
    name = unicodedata.normalize('NFC', name).strip() if isinstance(name, str) else ''
    if not FIXED_NAME_PATTERN.fullmatch(name):
        return None, "Nom non valide : 40 caractères au plus, lettres, chiffres, espaces et . _ - ' seulement."
    # Pas de délai maximal ici : interrompre le script laisserait une configuration à moitié écrite.
    # L'attente du verrou reste sous les 60 s de nginx.
    result = subprocess.run([MANAGE_SCRIPT, command, name, '--par', manage_author()],
                            stdin=subprocess.DEVNULL, capture_output=True, encoding='utf-8',
                            env={**os.environ, 'LOCK_WAIT': '30'})
    if result.returncode == 0:
        return result.stdout, None
    errors = [line for line in result.stderr.splitlines() if line.startswith('Erreur : ')]
    message = errors[-1].removeprefix('Erreur : ') + '.' if errors else f"Échec du script (code {result.returncode})."
    print(f"Gestion: {command} refusé à {auth.current_user()} : {message}", flush=True)
    return None, message[0].upper() + message[1:]

def qr_rows(text):
    """QR code d'un texte : une chaîne de 0 et de 1 par ligne, ou None s'il est indisponible"""
    try:
        result = subprocess.run(['qrencode', '-t', 'ASCII', '-m', '0', '-l', 'L', '-o', '-'],
                                input=text.encode('utf-8'), capture_output=True, check=True, timeout=10)
    except (OSError, subprocess.SubprocessError) as e:
        print(f"QR code indisponible: {type(e).__name__}", flush=True)
        return None
    # qrencode écrit deux caractères par module
    return [''.join('1' if c == '#' else '0' for c in line[::2])
            for line in result.stdout.decode('ascii').splitlines()]

def operation_state():
    """État de la dernière opération lancée d'ici : 'running', 'failed' ou 'idle'"""
    result = subprocess.run(['systemctl', 'show', OPERATION_UNIT, '--property=ActiveState', '--value'],
                            capture_output=True, text=True)
    return {'activating': 'running', 'active': 'running', 'deactivating': 'running',
            'failed': 'failed'}.get(result.stdout.strip(), 'idle')

def start_operation(*arguments):
    """Lancer le script de gestion en arrière-plan, sortie dans le même journal que le cron"""
    subprocess.run(['systemctl', 'reset-failed', OPERATION_UNIT], capture_output=True)
    result = subprocess.run(['systemd-run', '--quiet', '--no-block', f'--unit={OPERATION_UNIT}',
                             '--service-type=oneshot', f'--property=StandardOutput=append:{MANAGE_LOG}',
                             f'--property=StandardError=append:{MANAGE_LOG}',
                             MANAGE_SCRIPT, *arguments, '--par', manage_author()],
                            capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Gestion: {arguments[0]} non lancé : {result.stderr.strip()}", flush=True)
        return manage_error("Une opération est déjà en cours." if operation_state() == 'running'
                            else "L'opération n'a pas pu être lancée.", 409)
    print(f"Gestion: {arguments[0]} lancé par {auth.current_user()}", flush=True)
    return jsonify({'success': True})

def last_sync():
    """Dernière synchronisation terminée, d'après le journal : {'at', 'ok'} ou None"""
    try:
        with open(MANAGE_LOG, 'rb') as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 65536))
            text = f.read().decode('utf-8', 'replace')
    except OSError:
        return None
    started, last = set(), None
    for line in text.splitlines():
        begin = re.fullmatch(r'===== \S+ \S+ début : (?:sync|nouvelle-cle)\b.* \(pid (\d+)\) =====', line)
        end = re.fullmatch(r'===== (\S+ \S+) fin : code (\d+) \(pid (\d+)\) =====', line)
        if begin:
            started.add(begin.group(1))
        elif end and end.group(3) in started:
            last = {'at': end.group(1), 'ok': end.group(2) == '0'}
    return last

def load_history(limit=50):
    """Suivi des accès fixes et de la clé du serveur, du plus récent au plus ancien"""
    try:
        with open(FIXED_LOG, 'r', encoding='utf-8') as f:
            rows = [line.rstrip('\n').split('\t') for line in f]
    except FileNotFoundError:
        return []
    keys = ('at', 'action', 'name', 'client_ip', 'author')
    return [dict(zip(keys, row)) for row in reversed(rows[-limit:]) if len(row) == len(keys)]

@app.route('/gestion')
@auth.login_required
def manage():
    """Page de gestion : accès fixes, synchronisation, clé du serveur"""
    response = app.make_response(render_template('gestion.html'))
    # Interdire l'affichage dans une page d'un autre site, qui pourrait détourner les clics
    response.headers['Content-Security-Policy'] = "frame-ancestors 'none'"
    return response

@app.route('/api/manage')
@auth.login_required
def get_manage():
    """API : état affiché par la page de gestion"""
    peers = {peer['public_key']: peer for peer in parse_wg_show()}
    access = load_fixed_access()
    conn = sqlite3.connect(DB_PATH)
    for item in access:
        peer = peers.get(item['public_key'], {})
        # wg oublie les contacts antérieurs à son démarrage : compléter avec l'historique
        item['last_seen'] = peer.get('last_seen') or conn.execute(
            'SELECT MAX(timestamp) FROM connection_logs WHERE public_key = ?', (item['public_key'],)).fetchone()[0]
        item['is_online'] = peer.get('is_online', False)
    conn.close()

    with open(SERVER_PUBLIC_KEY, 'r') as f:
        public_key = f.read().strip()
    return jsonify({
        'success': True,
        'public_key': public_key,
        # Avec une adresse publique, les postes éloignés suivent seuls un changement de clé
        'public_key_url': CONFIG.get('PUBKEY_URL', ''),
        'public_key_since': datetime.fromtimestamp(os.path.getmtime(SERVER_PUBLIC_KEY)).isoformat(),
        'access': access,
        'history': load_history(),
        'last_sync': last_sync(),
        'operation': operation_state()
    })

@app.route('/api/manage/add', methods=['POST'])
@auth.login_required
def manage_add():
    """Créer un accès fixe. Seule réponse contenant sa configuration, conservée nulle part"""
    conf, error = run_manage('ajouter', manage_data().get('name'))
    if error:
        return manage_error(error)
    response = jsonify({'success': True, 'conf': conf, 'qr': qr_rows(conf.rstrip('\n'))})
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Accel-Buffering'] = 'no'  # nginx : pas de fichier temporaire
    return response

@app.route('/api/manage/remove', methods=['POST'])
@auth.login_required
def manage_remove():
    """Supprimer un accès fixe : coupure immédiate"""
    _, error = run_manage('supprimer', manage_data().get('name'))
    return manage_error(error) if error else jsonify({'success': True})

@app.route('/api/manage/sync', methods=['POST'])
@auth.login_required
def manage_sync():
    """Synchroniser les postes avec l'AD sans attendre le prochain passage"""
    manage_data()
    return start_operation('sync')

@app.route('/api/manage/newkey', methods=['POST'])
@auth.login_required
def manage_newkey():
    """Changer la clé du serveur : coupe tous les VPN en cours"""
    if manage_data().get('confirm') != 'CHANGER':
        return manage_error("Confirmation manquante.")
    return start_operation('nouvelle-cle')

if __name__ == '__main__':
    init_db()
    app.run(host='127.0.0.1', port=5000, debug=False)  # accès par nginx (HTTPS) uniquement

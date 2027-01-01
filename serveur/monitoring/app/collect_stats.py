#!/usr/bin/env python3
"""
Collecteur de statistiques WireGuard
Lance périodiquement pour enregistrer les stats dans la base de données
"""

import glob
import os
import re
import subprocess
import sqlite3
from datetime import datetime, timedelta
import sys

WG_INTERFACE = "wg0"
DB_PATH = "/opt/wireguard-monitor/data/stats.db"
CLIENTS_MAPPING = "/etc/wireguard/clients/ip_assignments.txt"
# Garder le trafic et les connexions pendant 30 jours, même après la suppression d'un poste
RETENTION_DAYS = 30
PEERS_DIR = "/etc/wireguard/peers.d"
# Accès fixes, hors rotation mensuelle : un fichier par accès
FIXED_DIR = "/etc/wireguard/fixed.d"
BASE_CONF = "/etc/wireguard/wg0-base.conf"
# En ligne : handshake de moins de 3 minutes
ONLINE_SECONDS = 180
# Déconnexion journalisée après 15 minutes sans handshake : un portable en veille se
# réveille brièvement toutes les quelques minutes, ce n'est pas une reconnexion
DISCONNECT_SECONDS = 900
# Attente maximale si la base est occupée
DB_TIMEOUT = 30

def init_db():
    """Initialiser la base de données SQLite"""
    conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
    cursor = conn.cursor()

    # Mode WAL (enregistré dans la base) : une lecture longue ne bloque plus les relevés
    try:
        cursor.execute('PRAGMA journal_mode=WAL')
    except sqlite3.OperationalError as e:
        print(f"Mode WAL non activé pour l'instant: {e}", file=sys.stderr)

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

    # Derniers compteurs connus de chaque pair, pour calculer le trafic de la minute
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS peer_counters (
            public_key TEXT PRIMARY KEY,
            rx INTEGER,
            tx INTEGER
        ) WITHOUT ROWID
    ''')

    # Table pour les logs de connexion/déconnexion
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS connection_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
            client_name TEXT,
            client_ip TEXT,
            public_key TEXT,
            endpoint TEXT,
            event_type TEXT,
            month TEXT
        )
    ''')

    cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_conn_timestamp ON connection_logs(timestamp)
    ''')

    cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_conn_client ON connection_logs(client_name)
    ''')

    # Table pour tracker l'état des connexions (par clé publique)
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS connection_states (
            public_key TEXT PRIMARY KEY,
            client_name TEXT,
            month TEXT,
            is_online INTEGER,
            last_endpoint TEXT,
            last_checked DATETIME
        )
    ''')

    conn.commit()
    conn.close()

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
                    elif len(parts) == 2:
                        # Support ancien format pour compatibilité
                        name, ip = parts
                        mapping[ip] = {
                            'name': name,
                            'month': 'N/A'
                        }
    except FileNotFoundError:
        print(f"Avertissement: fichier {CLIENTS_MAPPING} non trouvé")

    # Accès fixes : enregistrer leur nom, car leur adresse peut resservir après une suppression
    for path in glob.glob(os.path.join(FIXED_DIR, "*.conf")):
        try:
            with open(path, 'r', encoding='utf-8') as f:
                for line in f:
                    field, _, value = line.partition('=')
                    if field.strip() == 'AllowedIPs':
                        mapping[value.strip().split('/')[0]] = {
                            'name': os.path.basename(path)[:-5],
                            'month': 'N/A'
                        }
        except FileNotFoundError:
            continue  # supprimé entre-temps
    return mapping

def record_traffic(cursor, timestamp, peers):
    """Enregistrer le trafic écoulé depuis le relevé précédent, au total et par poste actif"""
    cursor.execute('SELECT public_key, rx, tx FROM peer_counters')
    previous = {row[0]: (row[1], row[2]) for row in cursor.fetchall()}
    total_rx = total_tx = 0

    for peer in peers:
        key, rx, tx = peer['public_key'], peer['transfer_rx'], peer['transfer_tx']
        if previous.get(key) == (rx, tx):
            continue
        if key in previous:
            old_rx, old_tx = previous[key]
            # Compteurs en baisse : WireGuard a redémarré, ils sont repartis de zéro
            if rx < old_rx or tx < old_tx:
                old_rx = old_tx = 0
            total_rx += rx - old_rx
            total_tx += tx - old_tx
            cursor.execute('INSERT OR REPLACE INTO client_traffic VALUES (?, ?, ?, ?)',
                           (key, timestamp, rx - old_rx, tx - old_tx))
        cursor.execute('INSERT OR REPLACE INTO peer_counters VALUES (?, ?, ?)', (key, rx, tx))

    removed = set(previous) - {peer['public_key'] for peer in peers}
    cursor.executemany('DELETE FROM peer_counters WHERE public_key = ?', [(key,) for key in removed])

    # Au tout premier relevé, il n'y a pas encore de point de comparaison
    if previous:
        cursor.execute('SELECT MAX(timestamp) FROM global_traffic')
        last = cursor.fetchone()[0]
        seconds = (timestamp - datetime.fromisoformat(last)).total_seconds() if last else 60
        cursor.execute('INSERT OR REPLACE INTO global_traffic VALUES (?, ?, ?, ?, ?)',
                       (timestamp, seconds, total_rx, total_tx,
                        sum(1 for peer in peers if peer['is_online'])))

def collect_stats():
    """Collecter les stats WireGuard et les enregistrer"""
    try:
        result = subprocess.run(['wg', 'show', WG_INTERFACE, 'dump'],
                              capture_output=True, text=True, check=True)

        lines = result.stdout.strip().split('\n')
        if len(lines) < 2:
            print("Aucun peer trouvé")
            return []

        clients_mapping = load_clients_mapping()
        conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
        cursor = conn.cursor()
        timestamp = datetime.now()

        stats_collected = 0
        peers_data = []

        for line in lines[1:]:  # Skip header
            parts = line.split('\t')
            if len(parts) >= 8:
                public_key = parts[0]
                # preshared_key = parts[1]  # Pas utilisé
                endpoint = parts[2] if parts[2] != '(none)' else 'Non connecté'
                allowed_ips = parts[3]
                last_handshake_ts = int(parts[4]) if parts[4] != '0' else 0
                transfer_rx = int(parts[5])
                transfer_tx = int(parts[6])
                # persistent_keepalive = parts[7]  # Pas utilisé

                # Extraire l'IP du client
                client_ip = allowed_ips.split('/')[0] if '/' in allowed_ips else allowed_ips
                client_info = clients_mapping.get(client_ip, {'name': f"Unknown-{client_ip}", 'month': 'N/A'})
                client_name = client_info['name']
                client_month = client_info['month']

                # Calculer le datetime du dernier handshake
                # last_handshake_ts contient un timestamp Unix absolu
                if last_handshake_ts > 0:
                    last_handshake = datetime.fromtimestamp(last_handshake_ts)
                    # Considéré en ligne si handshake dans les 3 dernières minutes
                    time_since_handshake = timestamp.timestamp() - last_handshake_ts
                    is_online = time_since_handshake < ONLINE_SECONDS
                else:
                    last_handshake = None
                    is_online = False

                # Ajouter aux données pour le tracking
                peers_data.append({
                    'client_name': client_name,
                    'client_ip': client_ip,
                    'public_key': public_key,
                    'endpoint': endpoint,
                    'is_online': is_online,
                    'last_handshake': last_handshake,
                    'transfer_rx': transfer_rx,
                    'transfer_tx': transfer_tx,
                    'month': client_month
                })

                stats_collected += 1

        record_traffic(cursor, timestamp, peers_data)

        conn.commit()
        conn.close()
        print(f"[{timestamp}] Statistiques collectées pour {stats_collected} peer(s)")

        # Ne plus fusionner - chaque configuration mensuelle doit être trackée séparément
        # pour que chaque IP (novembre/décembre) soit correctement loggée
        return peers_data

    except subprocess.CalledProcessError as e:
        print(f"Erreur lors de l'exécution de 'wg show': {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Erreur lors de la collecte: {e}", file=sys.stderr)
        sys.exit(1)

def cleanup_old_stats():
    """Nettoyer les anciennes statistiques"""
    try:
        conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
        cursor = conn.cursor()

        cursor.execute("DELETE FROM global_traffic WHERE timestamp < datetime('now', '-' || ? || ' days')",
                       (RETENTION_DAYS,))
        deleted = cursor.rowcount
        cursor.execute('''
            DELETE FROM client_traffic
            WHERE timestamp < datetime('now', '-' || ? || ' days')
        ''', (RETENTION_DAYS,))

        conn.commit()
        conn.close()

        if deleted > 0:
            print(f"Nettoyage: {deleted} minute(s) de trafic supprimée(s) (> {RETENTION_DAYS} jours)")

    except Exception as e:
        print(f"Erreur lors du nettoyage: {e}", file=sys.stderr)

def cleanup_old_connection_logs():
    """Nettoyer les anciens logs de connexion (30 jours)"""
    try:
        conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
        cursor = conn.cursor()

        cursor.execute('''
            DELETE FROM connection_logs
            WHERE timestamp < datetime('now', '-30 days')
        ''')

        deleted = cursor.rowcount
        conn.commit()
        conn.close()

        if deleted > 0:
            print(f"Nettoyage logs: {deleted} entrée(s) supprimée(s) (> 30 jours)")

    except Exception as e:
        print(f"Erreur lors du nettoyage des logs: {e}", file=sys.stderr)

def track_connections(current_peers):
    """Détecter les changements de connexion et les enregistrer"""
    try:
        conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
        cursor = conn.cursor()
        timestamp = datetime.now()

        # Charger les états précédents (par public_key)
        cursor.execute('SELECT public_key, is_online, last_endpoint FROM connection_states')
        previous_states = {row[0]: {'is_online': bool(row[1]), 'endpoint': row[2]}
                          for row in cursor.fetchall()}

        # Analyser l'état actuel de chaque peer
        for peer in current_peers:
            client_name = peer['client_name']
            if peer['month'] == 'N/A':
                # Lignes d'un accès fixe enregistrées avant que son nom soit connu
                cursor.execute('UPDATE connection_logs SET client_name = ? WHERE client_name = ? AND public_key = ?',
                               (client_name, f"Unknown-{peer['client_ip']}", peer['public_key']))
            is_online = peer['is_online']
            endpoint = peer['endpoint']
            month = peer.get('month', 'N/A')
            public_key = peer['public_key']

            # Utiliser public_key pour identifier uniquement chaque peer
            previous_state = previous_states.get(public_key)

            # Sans handshake récent mais depuis moins de 15 minutes : l'état ne change pas
            last_handshake = peer['last_handshake']
            offline_since = timestamp
            if last_handshake and not is_online:
                silence = (timestamp - last_handshake).total_seconds()
                if silence < DISCONNECT_SECONDS and previous_state and previous_state['is_online']:
                    is_online = True
                    endpoint = previous_state['endpoint']
                else:
                    offline_since = last_handshake + timedelta(seconds=ONLINE_SECONDS)

            if previous_state is None:
                # Nouveau client : si en ligne, logger la connexion
                if is_online:
                    cursor.execute('''
                        INSERT INTO connection_logs (timestamp, client_name, client_ip,
                                                    public_key, endpoint, event_type, month)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (timestamp, client_name, peer['client_ip'], peer['public_key'],
                          endpoint, 'CONNECT', month))
                    print(f"[{timestamp}] Nouvelle connexion: {client_name} ({month}) depuis {endpoint}")
            else:
                # Client existant : détecter changement d'état
                if is_online and not previous_state['is_online']:
                    # Connexion
                    cursor.execute('''
                        INSERT INTO connection_logs (timestamp, client_name, client_ip,
                                                    public_key, endpoint, event_type, month)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (timestamp, client_name, peer['client_ip'], peer['public_key'],
                          endpoint, 'CONNECT', month))
                    print(f"[{timestamp}] Connexion: {client_name} ({month}) depuis {endpoint}")
                elif not is_online and previous_state['is_online']:
                    # Déconnexion
                    cursor.execute('''
                        INSERT INTO connection_logs (timestamp, client_name, client_ip,
                                                    public_key, endpoint, event_type, month)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (offline_since, client_name, peer['client_ip'], peer['public_key'],
                          previous_state['endpoint'], 'DISCONNECT', month))
                    print(f"[{timestamp}] Déconnexion: {client_name} ({month}), hors ligne depuis {offline_since:%H:%M:%S}")

            # Mettre à jour l'état (clé: public_key)
            cursor.execute('''
                INSERT OR REPLACE INTO connection_states
                (public_key, client_name, month, is_online, last_endpoint, last_checked)
                VALUES (?, ?, ?, ?, ?, ?)
            ''', (public_key, client_name, month, 1 if is_online else 0, endpoint, timestamp))

        conn.commit()
        conn.close()

    except Exception as e:
        print(f"Erreur lors du tracking des connexions: {e}", file=sys.stderr)

def has_newer_key(client_name, month):
    """Le poste a-t-il en service une clé du même mois ou d'un mois plus récent ?"""
    pattern = re.compile(re.escape(client_name) + r'-(20\d{2}-\d{2})\.conf')
    matches = (pattern.fullmatch(name) for name in os.listdir(PEERS_DIR))
    return any(match and match.group(1) >= month for match in matches)

def close_removed_peers(current_peers):
    """
    Clore la connexion en cours des clés supprimées, puis oublier leur état.

    L'historique et le trafic restent jusqu'à la fin de la rétention : c'est après la révocation
    d'un poste volé qu'on a besoin de savoir quand et d'où il s'est connecté.
    La liste des clés valables vient des fichiers de configuration, pas seulement de 'wg show'.
    """
    try:
        if not os.path.exists(PEERS_DIR):
            print(f"Avertissement : {PEERS_DIR} n'existe pas")
            return

        config_pubkeys = set()
        conf_files = glob.glob(os.path.join(PEERS_DIR, "*.conf")) + glob.glob(os.path.join(FIXED_DIR, "*.conf"))
        for conf_file in conf_files + [BASE_CONF]:
            try:
                with open(conf_file, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line.startswith('PublicKey'):
                            # Format : PublicKey = xxxxx
                            config_pubkeys.add(line.split('=', 1)[1].strip())
            except Exception as e:
                # Ne rien conclure d'une liste incomplète
                print(f"Erreur lecture {conf_file}: {e}", file=sys.stderr)
                return

        if not config_pubkeys:
            print("Aucune clé publique trouvée dans les configurations")
            return

        # Fichier supprimé mais clé encore active dans WireGuard : la coupure sera vue au prochain relevé
        kept = config_pubkeys | {peer['public_key'] for peer in current_peers}

        conn = sqlite3.connect(DB_PATH, timeout=DB_TIMEOUT)
        cursor = conn.cursor()
        timestamp = datetime.now()
        previous_month = (timestamp.replace(day=1) - timedelta(days=1)).strftime('%Y-%m')

        cursor.execute('SELECT public_key, client_name, month, is_online, last_endpoint FROM connection_states')
        for public_key, client_name, month, is_online, endpoint in cursor.fetchall():
            if public_key in kept:
                continue
            if is_online:
                cursor.execute('''
                    SELECT client_name, client_ip, timestamp, month FROM connection_logs
                    WHERE public_key = ? ORDER BY id DESC LIMIT 1
                ''', (public_key,))
                last = cursor.fetchone()
                ended = timestamp
                if last:
                    # Relevé fait pendant le retrait de la clé : l'état a pu perdre le nom et le mois, pas l'historique
                    client_name, month = last[0], last[3]
                if last and has_newer_key(client_name, month):
                    # Le poste a déposé une autre clé depuis : simple fin de connexion, à son dernier trafic.
                    # Jamais avant son début : dans un même relevé, le trafic est daté juste avant la connexion
                    cursor.execute('SELECT MAX(timestamp) FROM client_traffic WHERE public_key = ?', (public_key,))
                    event, ended = 'DISCONNECT', max(last[2], cursor.fetchone()[0] or str(timestamp))
                    reason = 'Clé remplacée'
                elif month[:2] == '20' and month < previous_month:
                    event, reason = 'EXPIRED', 'Clé expirée'   # clé d'un mois passé, retirée par la rotation
                else:
                    event, reason = 'REVOKED', 'Accès révoqué'
                if last:
                    cursor.execute('''
                        INSERT INTO connection_logs (timestamp, client_name, client_ip,
                                                    public_key, endpoint, event_type, month)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    ''', (ended, last[0], last[1], public_key, endpoint, event, month))
                    print(f"[{timestamp}] {reason}: {last[0]} ({month}), connecté depuis {endpoint}")
            cursor.execute('DELETE FROM connection_states WHERE public_key = ?', (public_key,))

        conn.commit()
        conn.close()

    except Exception as e:
        print(f"Erreur lors du suivi des clés supprimées: {e}", file=sys.stderr)

if __name__ == '__main__':
    init_db()
    peers_data = collect_stats()
    track_connections(peers_data)
    close_removed_peers(peers_data)
    cleanup_old_stats()
    cleanup_old_connection_logs()

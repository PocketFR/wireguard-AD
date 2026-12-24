#!/usr/bin/env python3
"""Fonctions utilisées par install.sh : modèles, réseaux, keytab, réponses LDAP."""
import base64, ipaddress, re, shlex, struct, sys

def lire_reglages(chemin):
    reglages = {}
    for ligne in open(chemin, encoding='utf-8'):
        nom, separateur, valeur = ligne.strip().partition('=')
        if separateur and not nom.startswith('#'):
            reglages[nom] = ''.join(shlex.split(valeur))
    return reglages

# {{NOM}}, ou {{format:NOM}} : ps (chaîne PowerShell), ps-liste, ps-bool, re (expression régulière), virgules
FORMATS = {
    '': lambda v: v,
    're': re.escape,
    'virgules': lambda v: ', '.join(v.split()),
    'ps': lambda v: "'" + v.replace("'", "''") + "'",
    'ps-liste': lambda v: '@(' + ', '.join(FORMATS['ps'](x) for x in v.split()) + ')',
    'ps-bool': lambda v: '$true' if v == 'oui' else '$false',
}
def rendre(reglages, modele, sortie, *options):
    """Remplir un modèle. Option windows : BOM UTF-8 et fins de ligne CRLF, pour PowerShell 5.1"""
    valeurs = lire_reglages(reglages)
    def valeur(m):
        if m.group(2) not in valeurs:
            sys.exit(f'{modele} : réglage {m.group(2)} manquant')
        return FORMATS[m.group(1) or ''](valeurs[m.group(2)])
    texte = re.sub(r'\{\{(?:([a-z-]+):)?([A-Z][A-Z0-9_]*)\}\}', valeur, open(modele, encoding='utf-8').read())
    windows = 'windows' in options
    with open(sortie, 'w', encoding='utf-8-sig' if windows else 'utf-8', newline='\r\n' if windows else '\n') as f:
        f.write(texte)

def lire_reseaux(texte):
    liste = []
    for x in re.split(r'[\s,;]+', texte.strip()):
        if not x: continue
        try: reseau = ipaddress.IPv4Network(x, strict=False)
        except ValueError: sys.exit(f'{x} n’est pas un réseau valide (attendu : 192.168.1.0/24)')
        if '/' not in x: sys.exit(f'{x} : préciser le masque, par exemple {x}/24')
        if str(reseau) != x: sys.exit(f'{x} : l’adresse du réseau est {reseau}')
        liste.append(reseau)
    return liste
def reseaux(texte):
    """Valider et normaliser une liste de réseaux"""
    liste = lire_reseaux(texte)
    if not liste: sys.exit('indiquer au moins un réseau')
    if any(r.prefixlen == 0 for r in liste): sys.exit('0.0.0.0/0 n’est pas un réseau interne')
    print(*liste)
def routes(texte):
    """Réseaux à envoyer dans le VPN. 192.168.0.0/24 et 192.168.1.0/24 sont ceux de la plupart des box :
    les annoncer aussi en deux moitiés (/25) rend la route du VPN prioritaire sur celle de la maison."""
    liste = lire_reseaux(texte); sortie = [str(r) for r in liste]
    for box in map(ipaddress.IPv4Network, ('192.168.0.0/24', '192.168.1.0/24')):
        if any(box.subnet_of(r) for r in liste):
            sortie += [str(m) for m in box.subnets(1) if str(m) not in sortie]
    print(*sortie)
def prefixe(voulu, texte):
    """Vérifier <a.b>.0.0/16, ou en proposer un libre si voulu vaut auto"""
    occupes = lire_reseaux(texte)
    libre = lambda p: not any(ipaddress.IPv4Network(f'{p}.0.0/16').overlaps(r) for r in occupes)
    if voulu == 'auto':
        print(next(p for p in [f'172.{n}' for n in (20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 19, 18, 17, 16)] + [f'10.{n}' for n in range(200, 255)] if libre(p)))
        return
    if not re.fullmatch(r'\d{1,3}\.\d{1,3}', voulu): sys.exit('indiquer les deux premiers nombres, par exemple 172.20')
    try: reseau = ipaddress.IPv4Network(f'{voulu}.0.0/16')
    except ValueError: sys.exit(f'{voulu}.0.0/16 n’est pas un réseau valide')
    if not reseau.is_private: sys.exit(f'{reseau} n’est pas un réseau privé')
    if not libre(voulu): sys.exit(f'{reseau} recouvre un de vos réseaux internes')
    print(voulu)

def entrees_keytab(chemin):
    donnees = open(chemin, 'rb').read()
    if donnees[:2] != b'\x05\x02': sys.exit(f'{chemin} n’est pas un keytab valide')
    position, entrees = 2, []
    while position + 4 <= len(donnees):
        taille = struct.unpack('>i', donnees[position:position + 4])[0]; position += 4
        if taille <= 0: position += -taille; continue
        e, p = donnees[position:position + taille], 2; position += taille
        def bloc():
            nonlocal p
            n = struct.unpack('>H', e[p:p + 2])[0]; b = e[p + 2:p + 2 + n]; p += 2 + n; return b
        nombre = struct.unpack('>H', e[:2])[0]
        domaine = bloc(); parties = [bloc() for _ in range(nombre)]
        _, date, version, chiffrement = struct.unpack('>IIBH', e[p:p + 11]); p += 11
        cle = bloc()
        if len(e) - p >= 4: version = struct.unpack('>I', e[p:p + 4])[0] or version
        entrees.append((domaine, parties, date, version, chiffrement, cle))
    return entrees
def keytab(chemin):
    """Afficher principal, chiffrement et version (jamais la clé)"""
    for domaine, parties, _, version, chiffrement, _ in entrees_keytab(chemin):
        print(f"{b'/'.join(parties).decode()}@{domaine.decode()}", chiffrement, version)
def alias(source, sortie, compte):
    """Même clé, sous le nom du compte : c'est ce nom qu'il faut pour ouvrir une session Kerberos"""
    texte = lambda b: struct.pack('>H', len(b)) + b
    contenu = b'\x05\x02'
    for domaine, _, date, version, chiffrement, cle in entrees_keytab(source):
        e = struct.pack('>H', 1) + texte(domaine) + texte(compte.encode()) + struct.pack('>IIBH', 1, date, version & 255, chiffrement) + texte(cle) + struct.pack('>I', version)
        contenu += struct.pack('>i', len(e)) + e
    open(sortie, 'wb').write(contenu)

def ldif():
    for ligne in sys.stdin:
        nom, _, valeur = ligne.rstrip('\n').partition(':')
        if valeur.startswith(':'): valeur = base64.b64decode(valeur[1:]).decode('utf-8', 'replace')
        yield nom, valeur.strip()
def attribut(nom):
    """Valeurs d'un attribut dans une réponse LDAP lue sur l'entrée standard"""
    for n, v in ldif():
        if n.lower() == nom.lower(): print(v)
def conteneurs():
    """Nombre de postes par OU ou conteneur, du plus rempli au moins rempli"""
    compte = {}
    for n, v in ldif():
        if n == 'dn':
            parent = re.split(r'(?<!\\),', v, maxsplit=1)[1]; compte[parent] = compte.get(parent, 0) + 1
    for parent, n in sorted(compte.items(), key=lambda x: (-x[1], x[0].lower())): print(n, parent, sep='\t')

if __name__ == '__main__':
    actions = {f.__name__: f for f in (rendre, reseaux, routes, prefixe, keytab, alias, attribut, conteneurs)}
    actions[sys.argv[1]](*sys.argv[2:])

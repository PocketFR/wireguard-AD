#Requires -RunAsAdministrator
#Requires -Modules ActiveDirectory
<#
  Prépare l'Active Directory pour le serveur VPN WireGuard.
  À lancer UNE FOIS sur un contrôleur de domaine, avec un compte administrateur du domaine,
  depuis un dossier contenant aussi la demande de certificat ({{WEB_FQDN}}.csr).

  Ce script :
    1. crée l'enregistrement DNS {{WEB_FQDN}} -> {{SERVEUR_IP}}
    2. crée le compte de service {{AD_SERVICE}} (sans droit particulier, mot de passe aléatoire jamais affiché)
    3. exporte sa clé Kerberos (keytab) pour le serveur
    4. fait signer le certificat web par l'autorité de certification du domaine
    5. crée, s'il n'existe pas, le groupe autorisé à consulter le monitoring et à gérer le VPN
  Résultat : trois fichiers à copier sur le serveur (wgweb.keytab, serveur.cer, autorite.pem).
#>
param(
	[string]$ModeleCertificat = 'WebServer',
	[string]$Autorite,                                  # 'SERVEUR\NOM-CA' ; détectée si absente
	[string]$Groupe = 'WireGuard-Monitoring'
)
$ErrorActionPreference = 'Stop'
$Domaine = {{ps:AD_DOMAIN}}
$Realm   = {{ps:AD_REALM}}
$Nom     = {{ps:WEB_FQDN}}
$Adresse = {{ps:SERVEUR_IP}}
$Compte  = {{ps:AD_SERVICE}}
$Sortie  = Join-Path $PSScriptRoot 'resultat'
$Demande = Join-Path $PSScriptRoot "$Nom.csr"
New-Item -ItemType Directory -Path $Sortie -Force | Out-Null
function Etape($texte) { Write-Host "`n== $texte" -ForegroundColor Cyan }

$DC = (Get-ADDomainController -Discover -Writable -DomainName $Domaine).HostName[0]
Write-Host "Contrôleur de domaine utilisé : $DC"

Etape "1. Enregistrement DNS"
$hote = $Nom.Substring(0, $Nom.Length - $Domaine.Length - 1)
if (-not (Get-Command Add-DnsServerResourceRecordA -ErrorAction SilentlyContinue)) {
	Write-Warning "Outils DNS absents : créer à la main l'enregistrement A $Nom -> $Adresse"
} else {
	$existant = Get-DnsServerResourceRecord -ComputerName $DC -ZoneName $Domaine -Name $hote -RRType A -ErrorAction SilentlyContinue
	if (-not $existant) {
		Add-DnsServerResourceRecordA -ComputerName $DC -ZoneName $Domaine -Name $hote -IPv4Address $Adresse
		Write-Host "Créé : $Nom -> $Adresse"
	} elseif ($existant.RecordData.IPv4Address.IPAddressToString -contains $Adresse) {
		Write-Host "Déjà en place."
	} else {
		throw "$Nom existe déjà avec une autre adresse ($($existant.RecordData.IPv4Address.IPAddressToString -join ', ')). Rien n'a été modifié. Si un autre serveur l'utilise, relancer install.sh avec un autre nom de site ; sinon, corriger cet enregistrement vers $Adresse et relancer."
	}
}

Etape "2. Compte de service $Compte"
$continuer = $true
$existant = Get-ADUser -Server $DC -Filter "SamAccountName -eq '$Compte'" -Properties servicePrincipalName
if ($existant) {
	# Changer le mot de passe d'un compte utilisé ailleurs couperait l'autre service
	$autres = @($existant.servicePrincipalName | Where-Object { $_ -and $_ -ne "HTTP/$Nom" })
	if ($autres) { throw "Le compte $Compte sert déjà à $($autres -join ', '). Rien n'a été changé sur ce compte. Relancer install.sh et choisir un autre nom de compte de service." }
	Write-Warning "Le compte $Compte existe déjà. Continuer change son mot de passe : l'ancien keytab ne marchera plus."
	$continuer = (Read-Host 'Continuer ? (o/n)') -eq 'o'
} else {
	$secret = ConvertTo-SecureString ([guid]::NewGuid().ToString() + 'Aa1!') -AsPlainText -Force
	New-ADUser -Server $DC -Name $Compte -SamAccountName $Compte -AccountPassword $secret -Enabled $true `
		-PasswordNeverExpires $true -CannotChangePassword $true -KerberosEncryptionType AES256 `
		-Description 'Serveur VPN WireGuard : lecture des postes et authentification Kerberos'
	Write-Host "Compte créé."
}

Etape "3. Clé Kerberos (keytab)"
if ($continuer) {
	$doublon = @(Get-ADObject -Server $DC -Filter "servicePrincipalName -eq 'HTTP/$Nom'" -Properties sAMAccountName | Where-Object sAMAccountName -ne $Compte)
	if ($doublon) { throw "HTTP/$Nom est déjà attribué à $($doublon.sAMAccountName) : le retirer d'abord (setspn -D)." }
	$keytab = Join-Path $Sortie 'wgweb.keytab'
	if (Test-Path $keytab) { Remove-Item $keytab }
	# La sortie de ktpass contient la clé : elle est volontairement masquée
	$ErrorActionPreference = 'Continue'
	ktpass /princ "HTTP/$Nom@$Realm" /mapuser $Compte /mapop set +rndPass /crypto AES256-SHA1 /ptype KRB5_NT_PRINCIPAL /target $DC /out $keytab *> $null
	$ErrorActionPreference = 'Stop'
	if (-not (Test-Path $keytab)) { throw "ktpass n'a pas créé le keytab. Relancer dans une fenêtre PowerShell ouverte en administrateur du domaine." }
	Write-Host "Créé : $keytab"
}

Etape "4. Certificat web"
if (-not (Test-Path $Demande)) {
	Write-Warning "$Demande est absent : copier la demande de certificat à côté de ce script, puis relancer."
} else {
	if (-not $Autorite) {
		$conf = (Get-ADRootDSE -Server $DC).configurationNamingContext
		$cas = @(Get-ADObject -Server $DC -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$conf" -Filter 'objectClass -eq "pKIEnrollmentService"' -Properties dNSHostName, cn)
		if ($cas.Count -eq 1) { $Autorite = "$($cas[0].dNSHostName)\$($cas[0].cn)" }
		elseif ($cas.Count -gt 1) { Write-Warning "Plusieurs autorités : relancer avec -Autorite 'SERVEUR\NOM'"; $cas | ForEach-Object { Write-Host "  $($_.dNSHostName)\$($_.cn)" } }
		else { Write-Warning "Aucune autorité de certification dans ce domaine : voir LISEZMOI.md, partie Certificats." }
	}
	if ($Autorite) {
		$cer = Join-Path $Sortie 'serveur.cer'
		Remove-Item (Join-Path $Sortie 'serveur.*') -ErrorAction SilentlyContinue
		$ErrorActionPreference = 'Continue'
		certreq -submit -config $Autorite -attrib "CertificateTemplate:$ModeleCertificat" $Demande $cer
		$ErrorActionPreference = 'Stop'
		if (-not (Test-Path $cer)) { throw "Certificat non délivré : demande en attente d'approbation, ou modèle $ModeleCertificat non publié sur $Autorite." }
		$certificat = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $cer
		$chaine = New-Object System.Security.Cryptography.X509Certificates.X509Chain
		$chaine.ChainPolicy.RevocationMode = 'NoCheck'
		[void]$chaine.Build($certificat)
		$pem = $chaine.ChainElements | Select-Object -Skip 1 | ForEach-Object {
			"-----BEGIN CERTIFICATE-----`n" + [Convert]::ToBase64String($_.Certificate.RawData, 'InsertLineBreaks').Replace("`r", '') + "`n-----END CERTIFICATE-----`n"
		}
		[System.IO.File]::WriteAllText((Join-Path $Sortie 'autorite.pem'), ($pem -join ''))
		Write-Host "Certificat valable jusqu'au $($certificat.NotAfter.ToString('dd/MM/yyyy')) : noter cette date, il faudra le renouveler avant."
	}
}

Etape "5. Groupe $Groupe"
if (Get-ADGroup -Server $DC -Filter "SamAccountName -eq '$Groupe'") {
	Write-Host "Déjà en place."
} else {
	New-ADGroup -Server $DC -Name $Groupe -SamAccountName $Groupe -GroupScope Global -GroupCategory Security -Description 'Monitoring et gestion du VPN WireGuard'
	Write-Host "Créé, vide : y ajouter les administrateurs du VPN. Ses membres peuvent créer des accès."
}

Etape "Terminé. Copier ces fichiers sur le serveur :"
$fichiers = @('wgweb.keytab', 'serveur.cer', 'autorite.pem' | ForEach-Object { Join-Path $Sortie $_ } | Where-Object { Test-Path $_ })
Write-Host ('scp ' + (($fichiers | ForEach-Object { "`"$_`"" }) -join ' ') + ' "{{ECHANGE_SCP}}"') -ForegroundColor Yellow
Write-Host "Puis supprimer wgweb.keytab de ce contrôleur : ce fichier équivaut au mot de passe du compte $Compte."

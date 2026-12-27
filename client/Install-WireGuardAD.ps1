<#
  Installe le VPN WireGuard sur un poste du domaine {{AD_DOMAIN}}.
  À déployer par GPO : Configuration ordinateur > Stratégies > Paramètres Windows > Scripts > Démarrage.
  Placer dans le même dossier que ce script l'installeur officiel wireguard-amd64-<version>.msi.

  À chaque démarrage, ce script :
    - installe WireGuard s'il est absent, ou le met à jour si le MSI est plus récent ;
    - met en place l'agent, qui crée la clé du poste, n'en dépose que la partie publique sur le serveur (Kerberos, avec
      le compte de l'ordinateur), fait chiffrer la configuration par WireGuard, puis monte le VPN hors site et le retire
      sur site ;
    - si l'option est active, programme la mise à jour quotidienne de WireGuard par sa propre commande.
  Généré par install.sh : pour changer un réglage, relancer install.sh plutôt que modifier ce fichier.
#>
$Dossier     = "$env:ProgramFiles\WireGuardAD"
$Agent       = "$Dossier\Agent.ps1"
$WireGuard   = "$env:ProgramFiles\WireGuard\wireguard.exe"
$MiseAJour   = "$Dossier\MiseAJour.ps1"
$MiseAJourAuto       = {{ps-bool:OPTION_MAJ}}
$RedemarrageNocturne = {{ps-bool:OPTION_REDEMARRAGE}}
$RedemarrageAncien   = {{ps-bool:OPTION_REDEMARRAGE_ANCIEN}}

New-Item -ItemType Directory -Path $Dossier -Force | Out-Null
Start-Transcript -Path "$Dossier\installation.log" -Force | Out-Null

# 1. WireGuard : installé s'il est absent, mis à jour si le MSI placé à côté de ce script est plus récent.
# La version est lue dans le nom du fichier : garder le nom d'origine (wireguard-amd64-<version>.msi).
function Get-VersionMsi($fichier) {
	if ($fichier.Name -match '-(\d+)\.(\d+)(?:\.(\d+))?\.msi$') { return [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) }
}
function Get-VersionInstallee {
	if (-not (Test-Path $WireGuard)) { return $null }
	$v = (Get-Item $WireGuard).VersionInfo
	return [version]::new($v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart)
}
$architecture = if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'amd64' }
$installee = Get-VersionInstallee
$msi = Get-ChildItem -Path $PSScriptRoot -Filter "wireguard-$architecture-*.msi" -ErrorAction SilentlyContinue |
	Where-Object { Get-VersionMsi $_ } | Sort-Object { Get-VersionMsi $_ } | Select-Object -Last 1
if (-not $msi) {
	Write-Warning "Aucun wireguard-$architecture-<version>.msi dans $PSScriptRoot"
} elseif ($installee -and $installee -ge (Get-VersionMsi $msi)) {
	Write-Host "WireGuard $installee est à jour."
} else {
	# Pas dans Windows\Temp : un utilisateur pourrait y créer ce fichier d'avance, et le modifier avant son exécution par le compte Système
	$copie = "$Dossier\$($msi.Name)"
	# L'agent ne doit pas toucher au tunnel pendant l'installation. Le MSI relance lui-même un VPN en cours.
	$verrou = New-Object System.Threading.Mutex($false, 'Global\WireGuardAD')
	try { $obtenu = $verrou.WaitOne(60000) } catch [System.Threading.AbandonedMutexException] { $obtenu = $true }
	try {
		# Copie locale d'abord : hors site, le partage du domaine passe par le VPN, coupé pendant la mise à jour
		Copy-Item $msi.FullName $copie -Force -ErrorAction Stop
		$resultat = Start-Process msiexec.exe -ArgumentList '/i', "`"$copie`"", 'DO_NOT_LAUNCH=1', '/qn', '/norestart' -Wait -PassThru
		if (-not $installee) { $installee = 'absent' }
		Write-Host "WireGuard $installee -> $(Get-VersionInstallee) avec $($msi.Name) : code $($resultat.ExitCode)"
		if ($resultat.ExitCode -notin 0, 3010) { Write-Warning "Installation refusée, nouvel essai au prochain démarrage." }
	} catch {
		Write-Warning "Installation de $($msi.Name) impossible : $($_.Exception.Message)"
	} finally {
		Remove-Item $copie -Force -ErrorAction SilentlyContinue
		if ($obtenu) { $verrou.ReleaseMutex() }
		$verrou.Dispose()
	}
}

# 2. Agent, exécuté par le compte Système. Program Files : modifiable par les administrateurs seulement
$contenu = @'
# Agent VPN : monte le tunnel hors site, le retire sur site. Généré, ne pas modifier.
param([switch]$UneFois)

[System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
$UrlConfig      = {{ps:URL_CONFIG}}
$UrlDepot       = $UrlConfig -replace '/wireguard-config$', '/wireguard-key'   # clé publique du poste
$UrlClePublique = {{ps:PUBKEY_URL}}                                          # clé publique du serveur
$IPsDuSite      = {{ps-liste:SITE_PUBLIC_IPS}}
$Tunnel         = {{ps:TUNNEL}}
$EffacerIdentifiants = {{ps-bool:OPTION_EFFACEMENT}}
$JoursSansDomaine    = {{EFFACEMENT_JOURS}}
$Dossier    = "$env:ProgramFiles\WireGuardAD"
$WireGuard  = "$env:ProgramFiles\WireGuard\wireguard.exe"
$OutilWg    = "$env:ProgramFiles\WireGuard\wg.exe"
$Service    = "WireGuardTunnel`$$Tunnel"
$Fichier    = "$Dossier\$Tunnel.conf.dpapi"   # configuration chiffrée, lisible par le compte Système de ce poste seulement
$EnClair    = "$Dossier\$Tunnel.conf"         # secours, seulement si WireGuard n'a pas pu la chiffrer
$Temporaire = "$env:SystemRoot\System32\config\systemprofile\$Tunnel.conf.tmp"
$Depot      = "$env:ProgramFiles\WireGuard\Data\Configurations"   # WireGuard chiffre les fichiers déposés ici
$Temoin     = "$Dossier\derniere-configuration.txt"               # date de réception, puis empreinte
$Depose     = "$Dossier\cle-deposee.txt"                          # dépôt de clé sans réponse, effacé quand il aboutit
$Journal    = "$Dossier\agent.log"                                # sans aucune clé
Add-Type -AssemblyName System.Security

function Write-Journal([string]$Texte) {
	$lignes = @(Get-Content -LiteralPath $Journal -ErrorAction SilentlyContinue | Select-Object -Last 199)
	$lignes += "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Texte"
	Set-Content -LiteralPath $Journal -Value $lignes -Encoding UTF8
}

# Une configuration n'est acceptée que si elle est complète
function Get-Cle([string]$Texte, [string]$Nom) {
	$trouve = [regex]::Match($Texte, "(?m)^\s*$Nom\s*=\s*([A-Za-z0-9+/]{43}=)\s*$")
	if ($trouve.Success) { return $trouve.Groups[1].Value }
}
function Test-Configuration([string]$Texte) {
	if ($Texte -notmatch '^\s*\[Interface\]' -or $Texte -notmatch '(?m)^\s*Endpoint\s*=\s*\S') { return $false }
	foreach ($nom in 'PrivateKey', 'PublicKey', 'PresharedKey') { if (-not (Get-Cle $Texte $nom)) { return $false } }
	return $true
}

# Lire la configuration. Rien si le fichier est absent, abîmé, ou vient d'un autre poste.
function Read-Chiffree([string]$Chemin) {
	try {
		$octets = [System.Security.Cryptography.ProtectedData]::Unprotect([System.IO.File]::ReadAllBytes($Chemin), $null, 'CurrentUser')
		$texte = [System.Text.Encoding]::UTF8.GetString($octets)
		if (Test-Configuration $texte) { return $texte }
	} catch { }
}
function Read-Configuration {
	$texte = Read-Chiffree $Fichier
	if ($texte) { return $texte }
	if (Test-Path $EnClair) { return [System.IO.File]::ReadAllText($EnClair) }
}

# Écrire un texte dans le fichier temporaire, sans jamais le rendre lisible aux utilisateurs : il contient la clé privée.
# Ce fichier est dans un dossier réservé au système, et garde ses droits une fois déplacé.
function Write-Temporaire([string]$Texte) {
	[System.IO.File]::WriteAllText($Temporaire, '')
	$acl = Get-Acl -Path $Temporaire
	$acl.SetAccessRuleProtection($true, $false)
	$systeme = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-18'
	$acl.SetAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($systeme, 'FullControl', 'Allow')))
	Set-Acl -Path $Temporaire -AclObject $acl -ErrorAction Stop
	[System.IO.File]::WriteAllText($Temporaire, $Texte, (New-Object System.Text.UTF8Encoding $false))
}

# Retirer le gestionnaire WireGuard (icône et fenêtre, d'où l'on peut ajouter, modifier ou exporter des tunnels), et ce
# qu'un chiffrement interrompu aurait laissé. Le gestionnaire revient dès qu'on ouvre WireGuard ou qu'on l'installe.
function Remove-Gestionnaire {
	if (Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue) { & $WireGuard /uninstallmanagerservice 2>&1 | Out-Null }
	Remove-Item -Path $Temporaire, "$Depot\$Tunnel.conf", "$Depot\$Tunnel.conf.dpapi" -Force -ErrorAction SilentlyContinue
}

function Wait-Condition([scriptblock]$Condition) {
	$limite = (Get-Date).AddSeconds(60)
	while (-not (& $Condition)) {
		if ((Get-Date) -gt $limite) { return $false }
		Start-Sleep -Milliseconds 250
	}
	return $true
}

# Faire chiffrer la configuration par WireGuard : son gestionnaire, installé le temps de l'opération, chiffre ce qu'on
# dépose dans son dossier. Le résultat est relu puis rangé ailleurs : la fenêtre de WireGuard ne peut donc pas l'exporter.
# L'ancien fichier chiffré n'est remplacé qu'à la fin.
function Protect-Configuration([string]$Texte) {
	$lanceur = $null
	try {
		if ((Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue).Status -ne 'Running') {
			# Ne pas attendre la fin de cette commande : elle guette 30 s une icône, qui n'apparaît pas pour le compte Système
			$lanceur = Start-Process $WireGuard -ArgumentList '/installmanagerservice' -WindowStyle Hidden -PassThru -ErrorAction Stop
		}
		if (-not (Wait-Condition { (Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue).Status -eq 'Running' -and (Test-Path $Depot) })) {
			throw 'le gestionnaire de WireGuard ne démarre pas'
		}
		Write-Temporaire $Texte
		Remove-Item -Path "$Depot\$Tunnel.conf", "$Depot\$Tunnel.conf.dpapi" -Force -ErrorAction SilentlyContinue
		Move-Item -Path $Temporaire -Destination "$Depot\$Tunnel.conf" -Force -ErrorAction Stop
		if (-not (Wait-Condition { (Test-Path "$Depot\$Tunnel.conf.dpapi") -and -not (Test-Path "$Depot\$Tunnel.conf") })) {
			throw 'WireGuard n''a pas chiffré le fichier déposé'
		}
		$relue = Read-Chiffree "$Depot\$Tunnel.conf.dpapi"
		foreach ($nom in 'PrivateKey', 'PublicKey', 'PresharedKey') {
			if ((Get-Cle $relue $nom) -cne (Get-Cle $Texte $nom)) { throw 'le fichier chiffré ne correspond pas' }
		}
		Move-Item -Path "$Depot\$Tunnel.conf.dpapi" -Destination $Fichier -Force -ErrorAction Stop
	} finally {
		if ($lanceur -and -not $lanceur.HasExited) { Stop-Process -Id $lanceur.Id -Force -ErrorAction SilentlyContinue }
		Remove-Gestionnaire
	}
}

# Enregistrer une configuration, chiffrée. Si WireGuard n'y arrive pas, elle est gardée en clair, lisible par le compte
# Système seulement, pour ne pas priver le poste de VPN. Le chiffrement est retenté à la réception suivante, une heure après.
function Save-Configuration([string]$Texte) {
	if (-not (Test-Configuration $Texte)) { return $false }
	$debut = Get-Date
	try {
		Protect-Configuration $Texte
		Remove-Item -Path $EnClair -Force -ErrorAction SilentlyContinue
		Write-Journal "Configuration chiffrée en $([math]::Round(((Get-Date) - $debut).TotalSeconds, 1)) s."
		return $true
	} catch { Write-Journal "Configuration non chiffrée : $($_.Exception.Message)." }
	try {
		Write-Temporaire $Texte
		Move-Item -Path $Temporaire -Destination $EnClair -Force -ErrorAction Stop
		Remove-Item -Path $Fichier -Force -ErrorAction SilentlyContinue
		return $true
	} catch {
		Remove-Item -Path $Temporaire -Force -ErrorAction SilentlyContinue
		Write-Journal "Configuration non enregistrée : $($_.Exception.Message)"
		return $false
	}
}

# Clé publique correspondant à une clé privée. Rien si la clé privée est absente ou abîmée
function Get-ClePublique([string]$Privee) {
	if ($Privee -notmatch '^[A-Za-z0-9+/]{43}=$') { return }
	$publique = ($Privee | & $OutilWg pubkey 2>$null) -join ''
	if ($publique -match '^[A-Za-z0-9+/]{43}=$') { return $publique }
}
# Configuration de ce poste sur le serveur, avec sa clé publique à la place de la clé privée. Rien s'il n'a pas de clé de
# ce poste pour ce mois (404). Serveur injoignable : exception
function Get-ConfigurationPubliee {
	try {
		$reponse = Invoke-WebRequest -Uri $UrlConfig -UseDefaultCredentials -UseBasicParsing -TimeoutSec 30
		if ($reponse.Content -is [byte[]]) { return [System.Text.Encoding]::UTF8.GetString($reponse.Content) }
		return $reponse.Content
	} catch {
		if ($_.Exception.Response -and [int]$_.Exception.Response.StatusCode -eq 404) { return }
		throw
	}
}

# Récupérer la configuration du mois, et ne l'enregistrer que si elle a changé ou n'est pas encore chiffrée.
# Si le serveur n'a pas la clé de ce poste (nouveau mois, première installation, clé perdue), le poste en crée une et n'en
# dépose que la partie publique : la clé privée ne quitte jamais ce PC. L'ancienne configuration n'est remplacée qu'une
# fois la nouvelle clé acceptée. En cas d'échec, elle est gardée ; nouvel essai 5 minutes après, ou une heure après un dépôt.
function Get-Configuration {
	if ($script:DernierEssai -and ((Get-Date) - $script:DernierEssai).TotalMinutes -lt 5) { return }
	$script:DernierEssai = Get-Date
	$depot = $false
	try {
		$privee = Get-Cle (Read-Configuration) 'PrivateKey'
		$publique = Get-ClePublique $privee
		$publiee = Get-ConfigurationPubliee
		if (-not $publique -or (Get-Cle $publiee '# ClePublique') -cne $publique) {
			if ((Test-Path $Depose) -and [math]::Abs(((Get-Date) - (Get-Item $Depose).LastWriteTime).TotalMinutes) -lt 60) { return }
			Set-Content -Path $Depose -Value (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
			$depot = $true
			$privee = (& $OutilWg genkey 2>$null) -join ''
			$publique = Get-ClePublique $privee
			if (-not $publique) { throw 'wg.exe n''a pas créé de clé' }
			Invoke-WebRequest -Uri $UrlDepot -Method Put -Body $publique -ContentType 'text/plain' -UseDefaultCredentials -UseBasicParsing -TimeoutSec 30 | Out-Null
			$limite = (Get-Date).AddSeconds(60)
			do {
				Start-Sleep -Seconds 2
				try { $publiee = Get-ConfigurationPubliee } catch { $publiee = '' }
				$acceptee = ((Get-Cle $publiee '# ClePublique') -ceq $publique)
			} while (-not $acceptee -and (Get-Date) -lt $limite)
			if (-not $acceptee) { throw 'clé déposée, mais pas prise en compte par le serveur' }
			Write-Journal 'Nouvelle clé créée par le poste et acceptée par le serveur.'
		}
		$texte = $publiee -replace '(?m)^# ClePublique = .*$', "PrivateKey = $privee"
		if (-not (Test-Configuration $texte)) { return }
		$empreinte = [BitConverter]::ToString([System.Security.Cryptography.SHA256]::Create().ComputeHash([System.Text.Encoding]::UTF8.GetBytes($texte)))
		$connue = Get-Content -Path $Temoin -ErrorAction SilentlyContinue | Select-Object -Last 1
		$actuelle = Read-Chiffree $Fichier
		if ($empreinte -ne $connue -or -not $actuelle -or (Get-Cle $actuelle 'PublicKey') -cne (Get-Cle $texte 'PublicKey')) {
			if (-not (Save-Configuration $texte)) { return }
		}
		Set-Content -Path $Temoin -Value @((Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $empreinte)
		Remove-Item -Path $Depose -Force -ErrorAction SilentlyContinue
	} catch {
		# Serveur injoignable : rien d'anormal hors site. Ne noter que l'échec d'un dépôt
		if ($depot) { Write-Journal "Clé non renouvelée, nouvel essai dans une heure : $($_.Exception.Message)" }
	}
}
# Configuration absente ou illisible, d'un autre mois, ou reçue il y a plus d'une heure
function Test-ConfigurationAncienne {
	if (-not (Read-Configuration) -or -not (Test-Path $Temoin)) { return $true }
	$date = (Get-Item $Temoin).LastWriteTime
	return ($date.ToString('yyyy-MM') -ne (Get-Date -Format 'yyyy-MM')) -or ((Get-Date) - $date).TotalHours -ge 1
}

# Hors site, reprendre la clé publique du serveur si elle a changé
function Update-ClePublique([int]$Essais = 1) {
	if (-not $UrlClePublique) { return }
	for ($essai = 1; $essai -le $Essais; $essai++) {
		# Juste après une relance, le réseau peut mettre quelques secondes à revenir
		if ($essai -gt 1) { Start-Sleep -Seconds 5 }
		try {
			$reponse = Invoke-WebRequest -Uri $UrlClePublique -UseBasicParsing -TimeoutSec 15
			$cle = if ($reponse.Content -is [byte[]]) { [System.Text.Encoding]::ASCII.GetString($reponse.Content) } else { $reponse.Content }
			$cle = $cle.Trim()
			if ($cle -notmatch '^[A-Za-z0-9+/]{43}=$') { return }
			$actuelle = Read-Configuration
			if (-not $actuelle -or (Get-Cle $actuelle 'PublicKey') -ceq $cle) { return }
			if (Save-Configuration ($actuelle -replace '(?m)^(\s*PublicKey\s*=\s*)\S+', "`${1}$cle")) { Write-Journal 'Nouvelle clé publique du serveur.' }
			return
		} catch { }
	}
}

# Secondes depuis le dernier échange avec le serveur, ou depuis le montage du tunnel s'il n'y en a pas encore eu
function Get-AgeEchange {
	try {
		$sortie = (& $OutilWg show $Tunnel latest-handshakes 2>$null) -join ' '
		if ($sortie -notmatch '=\s+(\d+)\s*$') { return $null }
		$dernier = [long]$Matches[1]
		if ($dernier -gt 0) { return ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - $dernier) }
		$processus = (Get-CimInstance Win32_Service -Filter "Name='$Service'" -ErrorAction Stop).ProcessId
		if (-not $processus) { return $null }
		return ((Get-Date) - (Get-Process -Id $processus -ErrorAction Stop).StartTime).TotalSeconds
	} catch { return $null }
}

# Tunnel monté mais mort. Un VPN qui marche renouvelle son échange toutes les 2 minutes environ : au-delà de 5, la clé du
# serveur a changé, ou le tunnel utilise encore une ancienne clé du poste
function Test-TunnelMort {
	$age = Get-AgeEchange
	if ($null -eq $age -or $age -lt 300) { return $false }
	# En sortie de veille, l'échange est toujours ancien : laisser au tunnel le temps de reprendre seul
	Start-Sleep -Seconds 40
	$age = Get-AgeEchange
	return ($null -ne $age -and $age -ge 300)
}

function Install-Tunnel {
	$etat = Get-Service -Name $Service -ErrorAction SilentlyContinue
	$monte = ($etat -and $etat.Status -eq 'Running')
	$essais = 1
	if ($monte -and (Test-TunnelMort)) {
		# Le démonter avant de relire la clé : le poste repasse alors par le DNS de sa connexion Internet.
		# Attendre que le service ait disparu, sinon WireGuard refuse de le réinstaller
		Write-Journal 'VPN sans échange avec le serveur depuis plus de 5 minutes, relance.'
		& $WireGuard /uninstalltunnelservice $Tunnel 2>&1 | Out-Null
		[void](Wait-Condition { -not (Get-Service -Name $Service -ErrorAction SilentlyContinue) })
		$monte = $false
		$essais = 3
	}
	if (-not $monte) {
		if (-not (Read-Configuration)) { return }
		Update-ClePublique $essais
		$chemin = if (Read-Chiffree $Fichier) { $Fichier } else { $EnClair }
		& $WireGuard /installtunnelservice $chemin 2>&1 | Out-Null
		Start-Sleep -Seconds 3
		$etat = Get-Service -Name $Service -ErrorAction SilentlyContinue
	}
	if ($etat -and $etat.Status -eq 'Running' -and (Test-ConfigurationAncienne)) { Get-Configuration }
}
function Remove-Tunnel {
	if (Get-Service -Name $Service -ErrorAction SilentlyContinue) { & $WireGuard /uninstalltunnelservice $Tunnel 2>&1 | Out-Null }
	if (Test-ConfigurationAncienne) { Get-Configuration }
}

# Adresse publique vue d'Internet (STUN) : c'est elle qui dit si le poste est sur site
function Get-IPPublique {
	$serveurs = @(@('stun.l.google.com', 19302), @('stun1.l.google.com', 19302), @('stun.cloudflare.com', 3478), @('stun.nextcloud.com', 3478))
	foreach ($serveur in $serveurs) {
		$client = $null
		try {
			$adresse = [System.Net.Dns]::GetHostAddresses($serveur[0]) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
			if (-not $adresse) { continue }
			$client = [System.Net.Sockets.UdpClient]::new([System.Net.Sockets.AddressFamily]::InterNetwork)
			$client.Client.ReceiveTimeout = 1500
			$client.Connect($adresse, $serveur[1])
			$identifiant = New-Object byte[] 12
			[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($identifiant)
			[byte[]]$demande = @(0, 1, 0, 0, 0x21, 0x12, 0xA4, 0x42) + $identifiant
			[void]$client.Send($demande, $demande.Length)
			$source = New-Object System.Net.IPEndPoint ([System.Net.IPAddress]::Any, 0)
			$reponse = $client.Receive([ref]$source)
			$position = 20
			while ($position + 12 -le $reponse.Length) {
				$type = ([int]$reponse[$position] -shl 8) -bor [int]$reponse[$position + 1]
				$longueur = ([int]$reponse[$position + 2] -shl 8) -bor [int]$reponse[$position + 3]
				if (($type -eq 0x0020 -or $type -eq 0x0001) -and $reponse[$position + 5] -eq 1) {
					$ip = $reponse[($position + 8)..($position + 11)]
					if ($type -eq 0x0020) { $ip = @(($ip[0] -bxor 0x21), ($ip[1] -bxor 0x12), ($ip[2] -bxor 0xA4), ($ip[3] -bxor 0x42)) }
					return ($ip -join '.')
				}
				$position += 4 + $longueur + ((4 - $longueur % 4) % 4)
			}
		} catch { } finally { if ($client) { $client.Close() } }
	}
	return $null
}

# Option : effacer les identifiants de domaine mémorisés (HKLM\SECURITY\Cache) sur un poste qui n'a plus joint le domaine
# depuis trop longtemps (vol, perte). En cas de doute (date absente, horloge reculée), ils sont effacés.
function Invoke-ControleDomaine {
	$cle = 'HKLM:\SECURITY\Cache'
	$maintenant = (Get-Date).ToUniversalTime()
	$dernier = [DateTime]::new(2000, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
	try {
		$valeur = (Get-ItemProperty -LiteralPath $cle -Name 'LastConnection' -ErrorAction Stop).LastConnection
		$dernier = [DateTime]::Parse($valeur, $null, [System.Globalization.DateTimeStyles]::AssumeUniversal).ToUniversalTime()
	} catch { }
	$jours = ($maintenant - $dernier).TotalDays
	if ($jours -lt 1 -and $jours -ge 0) { return }
	$joint = $false
	nltest /dsgetdc:{{AD_DOMAIN}} 2>&1 | Out-Null
	if ($LASTEXITCODE -eq 0) {
		$sortie = (nltest /sc_verify:{{AD_DOMAIN}} 2>&1) -join "`n"
		$codes = @([regex]::Matches($sortie, 'Status = (\d+)') | ForEach-Object { $_.Groups[1].Value })
		$joint = ($codes.Count -gt 0 -and $codes[-1] -eq '0')
	}
	if ($joint) {
		New-ItemProperty -LiteralPath $cle -Name 'LastConnection' -Value $maintenant.ToString('o') -PropertyType String -Force | Out-Null
	} elseif ($jours -ge $JoursSansDomaine -or $jours -lt -1) {
		Remove-ItemProperty -LiteralPath $cle -Name 'NL$Control' -ErrorAction SilentlyContinue
		1..100 | ForEach-Object { Remove-ItemProperty -LiteralPath $cle -Name "NL`$$_" -ErrorAction SilentlyContinue }
	}
}

# Une seule vérification à la fois, entre la boucle et les événements réseau
$SansAdresse = 0   # échecs de suite de Get-IPPublique, dans la boucle
function Invoke-Verification([int]$Attente) {
	$verrou = New-Object System.Threading.Mutex($false, 'Global\WireGuardAD')
	try { $obtenu = $verrou.WaitOne($Attente) } catch [System.Threading.AbandonedMutexException] { $obtenu = $true }
	if (-not $obtenu) { return }
	try {
		if (Test-Path $WireGuard) {
			Remove-Gestionnaire
			$ip = Get-IPPublique
			if ($ip) {
				$script:SansAdresse = 0
				if ($IPsDuSite -contains $ip) { Remove-Tunnel } else { Install-Tunnel }
			} else {
				# Impossible de savoir si le poste est sur site : laisser le VPN en l'état. La configuration, elle, peut être
				# prise dès que le serveur répond. Prévenir après 5 échecs de suite, une fois, et pas si le réseau est coupé
				if (Test-ConfigurationAncienne) { Get-Configuration }
				if ([System.Net.NetworkInformation.NetworkInterface]::GetIsNetworkAvailable()) { $script:SansAdresse++ }
				if ($script:SansAdresse -eq 5) {
					Write-Journal 'Adresse publique introuvable (STUN, UDP 19302 et 3478 en sortie) : ce réseau bloque peut-être ces ports. VPN laissé en l''état.'
				}
			}
		}
		if ($EffacerIdentifiants) { Invoke-ControleDomaine }
	} finally { $verrou.ReleaseMutex(); $verrou.Dispose() }
}

if ($UneFois) { Invoke-Verification 100; return }
# Repartir d'un tunnel neuf au démarrage : il prend la dernière configuration reçue
if (Get-Service -Name $Service -ErrorAction SilentlyContinue) { & $WireGuard /uninstalltunnelservice $Tunnel 2>&1 | Out-Null }
while ($true) { Invoke-Verification 10000; Start-Sleep -Seconds 60 }
'@

# 3. Tâches planifiées : une boucle permanente, et une réaction immédiate aux changements de réseau
# Attendre que l'agent ait fini avant de l'arrêter. Tué entre la réception et l'enregistrement d'une nouvelle clé, il la
# perdrait, alors que le serveur a déjà supprimé l'ancienne : plus de VPN jusqu'au retour sur site. Quelques secondes en
# général ; au bout de 3 minutes, l'agent est considéré comme bloqué. Verrou gardé jusqu'à ce que les tâches soient remplacées.
$verrou = New-Object System.Threading.Mutex($false, 'Global\WireGuardAD')
try { $obtenu = $verrou.WaitOne(180000) } catch [System.Threading.AbandonedMutexException] { $obtenu = $true }
if (-not $obtenu) { Write-Warning "Agent occupé depuis plus de 3 minutes, arrêté quand même." }
Stop-ScheduledTask -TaskName 'WireGuardAD-Boucle' -ErrorAction SilentlyContinue
[System.IO.File]::WriteAllText($Agent, $contenu, (New-Object System.Text.UTF8Encoding $true))
$commande = "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$Agent`""
$systeme  = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest
$reglages = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew `
	-ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 200 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName 'WireGuardAD-Boucle' -Force -Principal $systeme -Settings $reglages `
	-Trigger (New-ScheduledTaskTrigger -AtStartup) `
	-Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $commande) | Out-Null

function Evenement($journal, $filtre) {
	"<EventTrigger><Enabled>true</Enabled><Subscription>&lt;QueryList&gt;&lt;Query Id=`"0`"&gt;&lt;Select Path=`"$journal`"&gt;*[System[$filtre]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription></EventTrigger>"
}
$declencheurs = @(
	(Evenement 'System' "Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=107")    # sortie de veille
	(Evenement 'Microsoft-Windows-WLAN-AutoConfig/Operational' 'EventID=8001 or EventID=8003')  # Wi-Fi connecté, déconnecté
	(Evenement 'Microsoft-Windows-Dhcp-Client/Operational' 'EventID=50036')                     # nouvelle adresse IP
	(Evenement 'Microsoft-Windows-NetworkProfile/Operational' 'EventID=10000 or EventID=10001') # changement de réseau
	'<SessionStateChangeTrigger><Enabled>true</Enabled><StateChange>SessionUnlock</StateChange></SessionStateChangeTrigger>'
	'<LogonTrigger><Enabled>true</Enabled></LogonTrigger>'
) -join "`n"
$xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>VPN WireGuard : réaction aux changements de réseau</Description></RegistrationInfo>
  <Triggers>
$declencheurs
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author"><Exec><Command>powershell.exe</Command><Arguments>$($commande.Replace('"', '&quot;')) -UneFois</Arguments></Exec></Actions>
</Task>
"@
Register-ScheduledTask -TaskName 'WireGuardAD-Reseau' -Xml $xml -Force | Out-Null
if ($obtenu) { $verrou.ReleaseMutex() }
$verrou.Dispose()

# Option : redémarrage chaque nuit, pour appliquer les mises à jour et les nouvelles clés
if ($RedemarrageNocturne) {
	Register-ScheduledTask -TaskName 'WireGuardAD-Redemarrage' -Force -Principal $systeme `
		-Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) `
		-Trigger (New-ScheduledTaskTrigger -Daily -At '03:00') `
		-Action (New-ScheduledTaskAction -Execute 'shutdown.exe' -Argument '/r /t 300') | Out-Null
} else {
	Unregister-ScheduledTask -TaskName 'WireGuardAD-Redemarrage' -Confirm:$false -ErrorAction SilentlyContinue
}

# Option : chaque jour à 13 h, redémarrer 30 minutes après un avertissement les postes dont le dernier démarrage est trop
# ancien. Vise les portables seulement mis en veille, où ce script de démarrage ne passerait jamais.
if ($RedemarrageAncien) {
	$verification = @'
-NoProfile -Command "if (((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalDays -ge {{REDEMARRAGE_JOURS}}) { shutdown.exe /r /t 1800; $h = (Get-Date).AddMinutes(30).ToString('HH\hmm'); msg.exe console /time:1800 ('Votre PC n''a pas été redémarré depuis plus de {{REDEMARRAGE_JOURS}} jours. Il redémarrera à {0} : enregistrez votre travail. Si besoin, vous pouvez le redémarrer avant {0} : menu Démarrer, bouton d''alimentation, puis Redémarrer.' -f $h) }"
'@
	Register-ScheduledTask -TaskName 'WireGuardAD-RedemarrageAncien' -Force -Principal $systeme `
		-Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable) `
		-Trigger (New-ScheduledTaskTrigger -Daily -At '13:00') `
		-Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $verification) | Out-Null
} else {
	Unregister-ScheduledTask -TaskName 'WireGuardAD-RedemarrageAncien' -Confirm:$false -ErrorAction SilentlyContinue
}

# Option : mise à jour quotidienne de WireGuard, sans attendre qu'un nouveau MSI soit déposé à côté de ce script
$contenuMiseAJour = @'
# Met WireGuard à jour avec sa commande « /update », qui télécharge la dernière version sur
# download.wireguard.com et ne l'installe que si sa signature est bonne. Généré, ne pas modifier.
$WireGuard = "$env:ProgramFiles\WireGuard\wireguard.exe"
$Journal   = "$env:ProgramFiles\WireGuardAD\mise-a-jour.log"
$Trace     = "$env:ProgramFiles\WireGuardAD\mise-a-jour.tmp"

function Write-Journal([string]$Texte) {
	$lignes = @(Get-Content -LiteralPath $Journal -ErrorAction SilentlyContinue | Select-Object -Last 199)
	$lignes += "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Texte"
	Set-Content -LiteralPath $Journal -Value $lignes -Encoding UTF8
}
function Get-VersionInstallee {
	if (-not (Test-Path $WireGuard)) { return 'absent' }
	$v = (Get-Item $WireGuard).VersionInfo
	return "$($v.FileMajorPart).$($v.FileMinorPart).$($v.FileBuildPart)"
}

$avant = Get-VersionInstallee
if ($avant -eq 'absent') { return }
# L'agent ne doit pas toucher au tunnel pendant l'installation. Le MSI relance lui-même un VPN en cours.
$verrou = New-Object System.Threading.Mutex($false, 'Global\WireGuardAD')
try { $obtenu = $verrou.WaitOne(60000) } catch [System.Threading.AbandonedMutexException] { $obtenu = $true }
if (-not $obtenu) { Write-Journal 'Agent occupé, nouvel essai au prochain passage.'; return }
try {
	$commande = Start-Process $WireGuard -ArgumentList '/update' -NoNewWindow -RedirectStandardError $Trace -PassThru -ErrorAction Stop
	if (-not $commande.WaitForExit(900000)) { Stop-Process -Id $commande.Id -Force -ErrorAction SilentlyContinue }
	# L'installeur ferme tous les wireguard.exe, donc aussi cette commande, avant d'avoir fini : c'est lui qu'il faut attendre
	Get-CimInstance Win32_Process -Filter "Name='msiexec.exe' AND ParentProcessId=$($commande.Id)" |
		ForEach-Object { Wait-Process -Id $_.ProcessId -Timeout 900 -ErrorAction SilentlyContinue }

	$apres = Get-VersionInstallee
	$message = "$(Get-Content -LiteralPath $Trace -ErrorAction SilentlyContinue | Select-Object -Last 1)" -replace '^[\d/]+ [\d:]+ ', ''
	if ($apres -ne $avant) {
		Write-Journal "WireGuard $avant -> $apres"
		# Le nouveau WireGuard installe son gestionnaire quelques secondes après : l'attendre pour pouvoir le retirer
		for ($i = 0; $i -lt 30; $i++) {
			$gestionnaire = Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue
			if ($gestionnaire -and $gestionnaire.Status -eq 'Running') { break }
			Start-Sleep -Seconds 1
		}
	} elseif ($message -match 'No update was found') {
		Write-Journal "WireGuard $avant est à jour."
	} else {
		Write-Journal "Mise à jour non faite, WireGuard reste en $avant. Dernier message : $message"
	}
} catch {
	Write-Journal "Mise à jour impossible : $($_.Exception.Message)"
} finally {
	# Retirer tout de suite le gestionnaire (icône et fenêtre de WireGuard), sans attendre que l'agent le fasse
	if (Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue) { & $WireGuard /uninstallmanagerservice 2>&1 | Out-Null }
	Get-CimInstance Win32_Process -Filter "Name='wireguard.exe'" | Where-Object { $_.CommandLine -like '*/installmanagerservice*' } |
		ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
	Remove-Item -LiteralPath $Trace -Force -ErrorAction SilentlyContinue
	$verrou.ReleaseMutex()
	$verrou.Dispose()
}
'@
if ($MiseAJourAuto) {
	[System.IO.File]::WriteAllText($MiseAJour, $contenuMiseAJour, (New-Object System.Text.UTF8Encoding $true))
	# Créée une seule fois : recréée à chaque démarrage, elle oublierait le passage manqué par un poste éteint à midi
	if (-not (Get-ScheduledTask -TaskName 'WireGuardAD-MiseAJour' -ErrorAction SilentlyContinue)) {
		Register-ScheduledTask -TaskName 'WireGuardAD-MiseAJour' -Principal $systeme `
			-Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
				-MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 1)) `
			-Trigger (New-ScheduledTaskTrigger -Daily -At '12:15' -RandomDelay (New-TimeSpan -Minutes 60)) `
			-Action (New-ScheduledTaskAction -Execute 'powershell.exe' `
				-Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$MiseAJour`"") | Out-Null
	}
} else {
	Unregister-ScheduledTask -TaskName 'WireGuardAD-MiseAJour' -Confirm:$false -ErrorAction SilentlyContinue
	Remove-Item -LiteralPath $MiseAJour -Force -ErrorAction SilentlyContinue
}

Start-ScheduledTask -TaskName 'WireGuardAD-Boucle'
Write-Host 'Agent VPN en place.'
Stop-Transcript | Out-Null

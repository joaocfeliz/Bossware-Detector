# Bossware Detector (Transparência) - version 1.1 - MIT licence
# LOCAL, read-only check. Sends no data, changes nothing, needs no administrator rights.
# Looks for processes, services, programs and scheduled tasks whose name matches known activity-monitoring,
# security or device-management software. A match is a clue, not proof, and a clean result
# does NOT guarantee that no monitoring exists. Not legal advice.
# Use only if your organisation's policy allows it; never bypass restrictions.
$Versao = '1.1'; $SerieAssinaturas = '1'
$GuardarRelatorio = $false   # set to $true to save a text report on the Desktop
$ErrorActionPreference = 'SilentlyContinue'
$rel = New-Object System.Collections.ArrayList
function Dizer($texto, $cor) {
  if ($cor) { Write-Host $texto -ForegroundColor $cor } else { Write-Host $texto }
  [void]$rel.Add([string]$texto)
}
Dizer 'WARNING: your organisation's security tools may log that you ran this script.' 'Yellow'
Dizer 'Run it only if your organisation's policy allows it, and never try to bypass restrictions.' 'Yellow'
Dizer ''
$listas = [ordered]@{
  'ACTIVITY MONITORING' = @('teramind','activtrak','hubstaff','veriato','worktime','timedoctor','time doctor','interguard','workpuls','desktime','monitask','insightful','controlio','kickidler','staffcop','clever control','worktivity','apploye','desklog','flowace','spyrix','currentware','sentrypc','workexaminer')
  'SECURITY / ANTIVIRUS'      = @('pandaendpoint','panda security','psuaservice','psanhost','crowdstrike','csagent','csfalcon','sentinelone','sentinelagent','mssense','sense','windefend','sophos','cylance','carbonblack','cbdefense','bitdefender','eset','trellix','mcafee','kaspersky','trendmicro','symantec','cortex','traps','elastic-agent','wazuh','watchguard')
  'DEVICE MANAGEMENT BY THE EMPLOYER' = @('intune','omadmclient','deviceenroller','ccmexec','sccm','airwatch','workspaceone','jamf','kandji','mosyle','hexnode','manageengine','meraki','tanium','ninjarmm','atera','connectwise','screenconnect','teamviewer','anydesk','rustdesk','action1','datto')
}
$significado = @{
  'ACTIVITY MONITORING' = 'Designed to record what you do (screen, apps, time). Your employer must inform you and cannot use it to control your job performance.'
  'SECURITY / ANTIVIRUS' = 'Protects the computer. Normal, but it collects technical data. You can ask what it sends.'
  'DEVICE MANAGEMENT BY THE EMPLOYER' = 'The employer configures and controls the device. Not surveillance by itself.'
}
Dizer ('Bossware Detector v{0} (signature list serial {1}). Scanning... (may take a few seconds)' -f $Versao, $SerieAssinaturas) 'Cyan'
$itens = New-Object System.Collections.ArrayList
$resumo = New-Object System.Collections.ArrayList
function Fonte($nome, $bloco) {
  try {
    $r = @(& $bloco)
    foreach ($x in $r) { [void]$itens.Add($x) }
    if ($r.Count -eq 0) { [void]$resumo.Add(("{0}: 0 items read (incomplete result?)" -f $nome)) }
    else { [void]$resumo.Add(("{0}: {1} items read" -f $nome, $r.Count)) }
  } catch {
    [void]$resumo.Add(("{0}: FAILED ({1})" -f $nome, $_.Exception.Message))
  }
}
Fonte 'Processes' { Get-Process -ErrorAction Stop | ForEach-Object { [pscustomobject]@{Tipo='Process'; Nome=$_.ProcessName; Detalhe=$_.Path} } }
Fonte 'Services' { Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object { [pscustomobject]@{Tipo='Service'; Nome=$_.Name; Detalhe=("$($_.DisplayName) | $($_.PathName)")} } }
Fonte 'Installed programs' {
  Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
    Where-Object { $_.DisplayName } | ForEach-Object { [pscustomobject]@{Tipo='Program'; Nome=$_.DisplayName; Detalhe=$_.Publisher} }
}
Fonte 'Scheduled tasks' { Get-ScheduledTask -ErrorAction Stop | ForEach-Object { [pscustomobject]@{Tipo='Task'; Nome=$_.TaskName; Detalhe=$_.TaskPath} } }

function Casa($nome, $texto) {
  if ($nome.Length -le 5) { return ($texto -match ('(?<![a-z0-9])' + [regex]::Escape($nome) + '(?![a-z0-9])')) }
  return $texto.Contains($nome)
}

$achados = foreach ($i in $itens) {
  $t = ("$($i.Nome) $($i.Detalhe)").ToLower()
  foreach ($cat in $listas.Keys) {
    $h = $listas[$cat] | Where-Object { Casa $_ $t } | Select-Object -First 1
    if ($h) { [pscustomobject]@{Categoria=$cat; Tipo=$i.Tipo; Nome=$i.Nome; Detalhe=$i.Detalhe}; break }
  }
}

Dizer ''
Dizer 'Sources checked:' 'Cyan'
foreach ($l in $resumo) { Dizer ('  ' + $l) }
Dizer ''
$cores = @('Red','Yellow','Cyan'); $n = 0; $total = 0
foreach ($cat in $listas.Keys) {
  $g = @($achados | Where-Object { $_.Categoria -eq $cat } | Sort-Object Nome, Tipo -Unique)
  if ($g.Count -gt 0) {
    $total += $g.Count
    Dizer ("=== {0}: {1} found ===" -f $cat, $g.Count) $cores[$n]
    Dizer $significado[$cat]
    $tabela = ($g | Select-Object Tipo, Nome, Detalhe | Format-Table -AutoSize -Wrap | Out-String -Width 200)
    Dizer $tabela
  }
  $n++
}
if ($total -eq 0) { Dizer 'No known program found. This does NOT guarantee that no monitoring exists.' 'Green' }
Dizer 'Note: a name match is a clue, not proof; server-side logs (VPN, proxy, email) are not visible here.'
Dizer 'Next step: ask your employer in writing what monitoring software exists, what data it collects, for what purpose, for how long, and who has access (Portuguese Labour Code art. 20; GDPR).'
if ($GuardarRelatorio) {
  $ficheiro = Join-Path ([Environment]::GetFolderPath('Desktop')) 'bossware_detector_report.txt'
  $rel | Out-File -FilePath $ficheiro -Encoding UTF8
  Write-Host ("Report saved to: " + $ficheiro) -ForegroundColor Green
}

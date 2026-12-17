# Bossware Detector (Transparência) - versão 1.1 - licença MIT
# Verificação LOCAL e só de leitura. Não envia dados, não altera nada, não precisa de administrador.
# Procura processos, serviços, programas e tarefas cujo nome coincide com software conhecido de monitorização
# de atividade, segurança ou gestão. Uma correspondência é uma pista, não uma prova, e um resultado limpo
# NÃO garante ausência de monitorização. Não é aconselhamento jurídico.
# Use apenas se a política da sua organização o permitir; nunca contorne bloqueios.
$Versao = '1.1'; $SerieAssinaturas = '1'
$GuardarRelatorio = $false   # mude para $true para guardar um ficheiro de texto no Ambiente de Trabalho
$ErrorActionPreference = 'SilentlyContinue'
$rel = New-Object System.Collections.ArrayList
function Dizer($texto, $cor) {
  if ($cor) { Write-Host $texto -ForegroundColor $cor } else { Write-Host $texto }
  [void]$rel.Add([string]$texto)
}
Dizer 'AVISO: as ferramentas de segurança da empresa podem registar que executou este script.' 'Yellow'
Dizer 'Execute-o apenas se a política da sua organização o permitir e nunca tente contornar bloqueios.' 'Yellow'
Dizer ''
$listas = [ordered]@{
  'MONITORIZAÇÃO DE ATIVIDADE' = @('teramind','activtrak','hubstaff','veriato','worktime','timedoctor','time doctor','interguard','workpuls','desktime','monitask','insightful','controlio','kickidler','staffcop','clever control','worktivity','apploye','desklog','flowace','spyrix','currentware','sentrypc','workexaminer')
  'SEGURANÇA / ANTIVÍRUS'      = @('pandaendpoint','panda security','psuaservice','psanhost','crowdstrike','csagent','csfalcon','sentinelone','sentinelagent','mssense','sense','windefend','sophos','cylance','carbonblack','cbdefense','bitdefender','eset','trellix','mcafee','kaspersky','trendmicro','symantec','cortex','traps','elastic-agent','wazuh','watchguard')
  'GESTÃO DO COMPUTADOR PELA EMPRESA' = @('intune','omadmclient','deviceenroller','ccmexec','sccm','airwatch','workspaceone','jamf','kandji','mosyle','hexnode','manageengine','meraki','tanium','ninjarmm','atera','connectwise','screenconnect','teamviewer','anydesk','rustdesk','action1','datto')
}
$significado = @{
  'MONITORIZAÇÃO DE ATIVIDADE' = 'Feito para registar o que faz (ecrã, aplicações, tempo). A empresa tem de o informar e não o pode usar para controlar o seu desempenho.'
  'SEGURANÇA / ANTIVÍRUS' = 'Protege o computador. É normal, mas recolhe dados técnicos. Pode perguntar o que envia.'
  'GESTÃO DO COMPUTADOR PELA EMPRESA' = 'A empresa configura e controla o equipamento. Não é vigilância por si só.'
}
Dizer ('Bossware Detector v{0} (assinaturas série {1}). A verificar... (pode demorar alguns segundos)' -f $Versao, $SerieAssinaturas) 'Cyan'
$itens = New-Object System.Collections.ArrayList
$resumo = New-Object System.Collections.ArrayList
function Fonte($nome, $bloco) {
  try {
    $r = @(& $bloco)
    foreach ($x in $r) { [void]$itens.Add($x) }
    if ($r.Count -eq 0) { [void]$resumo.Add(("{0}: 0 itens lidos (resultado incompleto?)" -f $nome)) }
    else { [void]$resumo.Add(("{0}: {1} itens lidos" -f $nome, $r.Count)) }
  } catch {
    [void]$resumo.Add(("{0}: FALHOU ({1})" -f $nome, $_.Exception.Message))
  }
}
Fonte 'Processos' { Get-Process -ErrorAction Stop | ForEach-Object { [pscustomobject]@{Tipo='Processo'; Nome=$_.ProcessName; Detalhe=$_.Path} } }
Fonte 'Serviços' { Get-CimInstance Win32_Service -ErrorAction Stop | ForEach-Object { [pscustomobject]@{Tipo='Serviço'; Nome=$_.Name; Detalhe=("$($_.DisplayName) | $($_.PathName)")} } }
Fonte 'Programas instalados' {
  Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*','HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*' |
    Where-Object { $_.DisplayName } | ForEach-Object { [pscustomobject]@{Tipo='Programa'; Nome=$_.DisplayName; Detalhe=$_.Publisher} }
}
Fonte 'Tarefas agendadas' { Get-ScheduledTask -ErrorAction Stop | ForEach-Object { [pscustomobject]@{Tipo='Tarefa'; Nome=$_.TaskName; Detalhe=$_.TaskPath} } }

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
Dizer 'Fontes verificadas:' 'Cyan'
foreach ($l in $resumo) { Dizer ('  ' + $l) }
Dizer ''
$cores = @('Red','Yellow','Cyan'); $n = 0; $total = 0
foreach ($cat in $listas.Keys) {
  $g = @($achados | Where-Object { $_.Categoria -eq $cat } | Sort-Object Nome, Tipo -Unique)
  if ($g.Count -gt 0) {
    $total += $g.Count
    Dizer ("=== {0}: {1} encontrado(s) ===" -f $cat, $g.Count) $cores[$n]
    Dizer $significado[$cat]
    $tabela = ($g | Select-Object Tipo, Nome, Detalhe | Format-Table -AutoSize -Wrap | Out-String -Width 200)
    Dizer $tabela
  }
  $n++
}
if ($total -eq 0) { Dizer 'Nenhum programa conhecido encontrado. Isto NÃO garante que não haja monitorização.' 'Green' }
Dizer 'Nota: uma correspondência por nome é uma pista, não uma prova; registos do servidor (VPN, proxy, email) não são visíveis aqui.'
Dizer 'Próximo passo: peça por escrito à empresa que software de monitorização existe, que dados recolhe, com que finalidade, por quanto tempo e quem tem acesso (CT art. 20.º; RGPD).'
if ($GuardarRelatorio) {
  $ficheiro = Join-Path ([Environment]::GetFolderPath('Desktop')) 'transparencia_relatorio.txt'
  $rel | Out-File -FilePath $ficheiro -Encoding UTF8
  Write-Host ("Relatório guardado em: " + $ficheiro) -ForegroundColor Green
}

# Transparência Scan

**Estou a ser monitorizado no computador da empresa?** Uma ferramenta gratuita e de código aberto que procura, só no teu computador e só em leitura, programas de monitorização de atividade, segurança (antivírus/EDR) e gestão (MDM).

- Não envia dados para a internet (sem telemetria).
- Não altera nada e não precisa de administrador.
- Explica cada achado em linguagem simples e gera um pedido de informação à empresa (Código do Trabalho, art. 20.º; RGPD).

## Estado e limites
- O script PowerShell foi testado num computador Windows real (um teste, sem falsos positivos). O programa com interface e os módulos macOS ainda não foram validados em máquinas reais.
- Deteção por nome: pode ter falsos positivos e negativos, e não vê registos do lado do servidor.
- Em equipamentos geridos, as ferramentas de segurança da empresa podem registar a execução. Corre apenas se a política o permitir.
- Isto é informação, e não aconselhamento jurídico. Queixas: CNPD (dados pessoais) ou ACT (condições de trabalho).

## Sem instalar nada
**PowerShell:** abre o PowerShell (sem administrador), cola o conteúdo de `transparencia.ps1` e prime Enter. Mostra logo, por cores, o que parece monitorização de atividade, segurança ou gestão. (Se a empresa bloquear o PowerShell, não contornes.)

Abre `verificador.html` no navegador: cola os nomes que vês no Gestor de Tarefas e recebes a explicação e o pedido de informação à empresa. Lê também `docs/guia_trabalhadores.pdf`.

## Para quem não percebe de código (Windows)
1. Vai a **Releases** (ou ao separador *Actions*, artefacto `TransparenciaScan-windows`) e descarrega `TransparenciaScan.exe` e `SHA256.txt`.
2. Confere a soma de verificação: `Get-FileHash TransparenciaScan.exe` deve dar o valor de `SHA256.txt`.
3. Faz duplo clique. O Windows pode avisar (programa não assinado): *Mais informações > Executar mesmo assim*.
4. Marca a caixa de confirmação e carrega em **Verificar este computador**.

Alternativa com Python instalado: descarrega o projeto e faz duplo clique em `Iniciar.bat`.

## Antes de usar num equipamento da empresa
Corre-o apenas se a política interna o permitir; na dúvida, pede autorização à equipa de informática. Não contornes bloqueios. Um programa de segurança ou de gestão é normalmente legítimo; o que a lei exige é finalidade, proporcionalidade e transparência, e que a monitorização não seja usada para controlar o desempenho.

## Atualizar a lista de programas (opcional)
Na janela, marca "Procurar antes uma lista mais recente" ou corre `python -m transparencia atualizar`. Só descarrega: não envia versão, nome ou sistema. A lista é aceite apenas com assinatura digital válida e número de série superior; nunca se atualiza o código do programa. Mantenedores: ver `tools/` e `docs/AUTOMACAO.md`.

## Funcionalidades experimentais (Windows)
- **Câmara e microfone em uso agora**: lido do registo do Windows (só leitura). Normal em videochamadas.
- **Assinatura digital**: mostra quem assina cada programa relevante; programas sem assinatura válida ganham pontos.
Ambas ainda não foram testadas em equipamento real; ajuda a validá-las.

## Limites
- A deteção é por nome: é uma pista, não uma prova. Um resultado limpo não garante ausência de monitorização (registos de servidor, VPN, proxy e email não são visíveis).
- Windows e macOS ainda precisam de testes em equipamentos reais. Isto não é aconselhamento jurídico.

## Linha de comandos
`python -m transparencia triage|baseline|scan [--saida relatorio.html]`

## Contribuir
Acrescenta nomes e domínios em `transparencia/assinaturas.json` (ver CONTRIBUTING.md). Licença MIT.

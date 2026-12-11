---
title: "Logs avançados: PowerShell, WMI e execução remota no Windows"
icone: terminal
date: 2026-12-10 18:20:00 -0300
categories: [Blue Team, N2]
tags: [blue team, powershell, wmi, winrm, psexec, logs, windows]
description: "Como ligar e ler os logs de PowerShell (4103, 4104, transcrição, downgrade para v2), os rastros do WMI e da persistência por WMI, e o que PsExec, WinRM, WMI remoto e tarefas remotas deixam na máquina de destino."
image:
  path: /assets/img/posts/logs-avancados-powershell-wmi.webp
  alt: "Capa: Logs avançados: PowerShell, WMI e execução remota no Windows"
---

PowerShell e WMI são ferramentas de administração. Os atacantes usam porque já estão instalados, são confiáveis
e fazem de tudo: baixar arquivos, rodar código só na memória, executar comandos em outras máquinas. A defesa não
é bloquear (os administradores precisam deles), e sim **registrar bem** e saber ler os registros.

## PowerShell: os quatro registros

| Registro | Onde | O que grava |
|---|---|---|
| **Script Block Logging** (4104) | `Microsoft-Windows-PowerShell/Operational` | O código executado, **depois de decodificado**, inclusive o que veio em Base64 ou foi baixado para a memória |
| **Module Logging** (4103) | Mesmo canal | Cada comando e os parâmetros usados |
| **Transcrição** | Arquivos de texto em uma pasta definida | Tudo o que apareceu na sessão, entrada e saída |
| **Início do motor** (400, 403, 800) | Log clássico `Windows PowerShell` | Início e fim de cada sessão, com `HostApplication` e `EngineVersion` |

Ative por GPO em *Configuração do Computador → Modelos Administrativos → Componentes do Windows → Windows
PowerShell*, ou pelo registro:

```powershell
$base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
New-Item "$base\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty "$base\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1
New-Item "$base\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty "$base\ModuleLogging" -Name EnableModuleLogging -Value 1
Set-ItemProperty "$base\ModuleLogging\ModuleNames" -Name '*' -Value '*'
```

> Mesmo sem a política, o PowerShell 5 grava como **4104 de nível Aviso** os blocos que contêm palavras
> suspeitas (como `VirtualAlloc` ou `FromBase64String`). Filtrar 4104 com `Level=3` é uma busca barata e útil.
{: .prompt-tip }

Aumente também o tamanho do canal `PowerShell/Operational` (o padrão de 15 MB enche em horas em servidores
movimentados) e envie-o ao SIEM.

### O que procurar no 4104

```text
index=wineventlog source="*PowerShell/Operational" EventCode=4104
  (ScriptBlockText="*DownloadString*" OR ScriptBlockText="*Net.WebClient*" OR ScriptBlockText="*Invoke-Expression*"
   OR ScriptBlockText="*IEX*" OR ScriptBlockText="*FromBase64String*" OR ScriptBlockText="*VirtualAlloc*"
   OR ScriptBlockText="*AmsiUtils*" OR ScriptBlockText="*-bxor*")
| table _time host ScriptBlockText
```

Scripts grandes são divididos em vários eventos 4104, ligados pelo `ScriptBlockId` e numerados em
`MessageNumber`/`MessageTotal`. Junte as partes antes de concluir.

### Downgrade para o PowerShell 2

O PowerShell 2.0 não tem Script Block Logging nem AMSI. Um atacante que roda `powershell -version 2` escapa de
quase todo registro. O rastro fica no evento **400** do log clássico, com `EngineVersion=2.0`.

```text
index=wineventlog source="WinEventLog:Windows PowerShell" EventCode=400 "EngineVersion=2.0"
| table _time host HostApplication
```

A correção é remover o recurso: `Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root`.

## WMI

O WMI permite consultar e alterar quase tudo no Windows, local ou remotamente. Os rastros:

| Uso | Evidência |
|---|---|
| Executar comando local ou remoto (`wmic process call create`, `Invoke-CimMethod`) | Processo filho de `WmiPrvSE.exe` (Sysmon 1) |
| Persistência por assinatura de evento (T1546.003) | Sysmon 19 (filtro), 20 (consumidor), 21 (vínculo); evento 5861 no `WMI-Activity/Operational` |
| Erros de consulta, inclusive reconhecimento | 5857 e 5858 no `WMI-Activity/Operational` |

Assinaturas WMI legítimas são raras. Liste as existentes em uma máquina:

```powershell
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding
```

Um `CommandLineEventConsumer` rodando `powershell.exe` ou um executável em pasta de usuário é sinal fortíssimo
de persistência.

## Execução remota: o que fica no destino

O atacante executa comandos em outra máquina usando credenciais roubadas (movimento lateral). Em quase todos os
métodos, o destino registra um **logon tipo 3** (rede) no 4624 e mais algum rastro específico:

| Método | Rastro no destino |
|---|---|
| **PsExec** e clones | Serviço novo (7045): `PSEXESVC` ou nome aleatório; acesso a `ADMIN$` (5145); pipe nomeado (Sysmon 17/18); processo filho do serviço |
| **WMI remoto** | 4624 tipo 3 + processo filho de `WmiPrvSE.exe` |
| **WinRM / PowerShell Remoting** | `wsmprovhost.exe` como pai; evento 91 no `WinRM/Operational`; 4104 com o código |
| **Tarefa agendada remota** | 4698 (tarefa criada) logo após um 4624 tipo 3 da mesma conta |
| **Serviço remoto** (`sc \\host create`) | 7045 + 4624 tipo 3 |
| **RDP** | 4624 tipo 10; 1149 no `TerminalServices-RemoteConnectionManager` |

Uma busca que pega vários desses de uma vez: processos iniciados por `WmiPrvSE.exe`, `wsmprovhost.exe` ou
`services.exe` executando interpretadores.

```text
index=sysmon EventCode=1
  (ParentImage="*\\WmiPrvSE.exe" OR ParentImage="*\\wsmprovhost.exe" OR ParentImage="*\\services.exe")
  (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\rundll32.exe" OR Image="*\\mshta.exe")
| stats count values(CommandLine) AS comandos BY host ParentImage User
```

Ferramentas de gerência (SCCM, antivírus, monitoramento) também aparecem aqui. Documente as legítimas e
transforme a busca em regra com exceções.

## Testando em laboratório

Comandos inofensivos para gerar cada evidência em uma VM de teste:

```powershell
# 4104 de nível Aviso (palavra suspeita, sem efeito nenhum)
powershell -NoProfile -Command "'VirtualAlloc' | Out-Null"

# processo filho do WmiPrvSE (abre a calculadora; feche depois)
Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = 'calc.exe' }

# 400 com EngineVersion 2.0 (só funciona se o recurso v2 estiver instalado)
powershell -version 2 -Command "exit"
```

## Teste seu conhecimento

1. Por que o 4104 é mais valioso do que a linha de comando do processo para entender um PowerShell malicioso?
2. Como detectar um downgrade para o PowerShell 2 e como evitá-lo?
3. Que dois eventos juntos indicam uma tarefa agendada criada remotamente?

<details markdown="1">
<summary>Respostas</summary>

1. Porque ele grava o código **depois** de decodificado e inclui o que foi baixado e executado só na memória. A
   linha de comando mostra apenas o Base64 ou o comando de download.
2. Pelo evento 400 do log `Windows PowerShell` com `EngineVersion=2.0`. A prevenção é remover o recurso
   `MicrosoftWindowsPowerShellV2Root`.
3. Um 4624 com `LogonType=3` (logon pela rede) e, logo em seguida, um 4698 (tarefa criada) feito pela mesma conta
   na máquina de destino.

</details>

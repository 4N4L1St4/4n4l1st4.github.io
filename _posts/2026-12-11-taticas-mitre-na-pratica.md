---
title: "Táticas do ATT&CK na prática: da execução à exfiltração"
icone: layer-group
date: 2026-12-10 16:10:00 -0300
categories: [Blue Team, N2]
tags: [blue team, mitre att&ck, persistência, movimento lateral, c2, exfiltração]
description: "As seis táticas que mais aparecem numa investigação, com as técnicas comuns, o evento que cada uma deixa e uma busca pronta, e como mapear um incidente no ATT&CK Navigator."
image:
  path: /assets/img/posts/taticas-mitre-na-pratica.webp
  alt: "Capa: Táticas do ATT&CK na prática: da execução à exfiltração"
---

No N1 você aprendeu a ler a matriz do [ATT&CK](/posts/mitre-attack/). Aqui o foco é o que fazer com ela durante
uma investigação. Para cada tática que mais aparece depois do acesso inicial, você vai ver **as técnicas
comuns**, **o rastro que cada uma deixa** e **uma busca** para encontrá-lo. No fim, você mapeia um incidente
inteiro no Navigator.

> As buscas usam Sysmon e os eventos de segurança do Windows no formato Splunk (`index=sysmon`, `index=wineventlog`).
> Adapte os nomes de índice e campo ao seu SIEM. Na aula de ferramentas de hunting você verá as mesmas ideias em KQL
> e ES|QL.
{: .prompt-info }

## Execução (TA0002)

O atacante precisa rodar código. Quase sempre isso passa por um interpretador ou por um binário do próprio
Windows.

| Técnica | Rastro | Onde ver |
|---|---|---|
| PowerShell (T1059.001) | `-enc`, `IEX`, `DownloadString`, `-w hidden` | Sysmon 1, PowerShell 4104 (Script Block) |
| Cmd (T1059.003) | `cmd.exe /c` com cadeias de comandos | Sysmon 1, Security 4688 |
| WMI (T1047) | `WmiPrvSE.exe` como pai de processos | Sysmon 1 (ParentImage) |
| Arquivo malicioso (T1204.002) | Office ou leitor de PDF abrindo um shell | Sysmon 1 (ParentImage) |

O sinal mais forte não é o processo em si, e sim a **relação pai e filho**. Ninguém abre o PowerShell a
partir do Word num dia normal:

```text
index=sysmon EventCode=1
  (ParentImage="*\\winword.exe" OR ParentImage="*\\excel.exe" OR ParentImage="*\\outlook.exe")
  (Image="*\\powershell.exe" OR Image="*\\cmd.exe" OR Image="*\\wscript.exe" OR Image="*\\mshta.exe")
| table _time host User ParentImage Image CommandLine
```

> O evento **4104** (Script Block Logging) é do canal `Microsoft-Windows-PowerShell/Operational`, e não do Sysmon.
> Ele grava o script **já decodificado**, mesmo quando foi enviado em Base64 com `-enc`. Habilite-o por GPO.
{: .prompt-tip }

## Persistência (TA0003)

O atacante quer sobreviver a um reinício. As técnicas mais vistas são poucas, e todas deixam evento.

| Técnica | Rastro | Evento |
|---|---|---|
| Chaves Run e pasta Inicializar (T1547.001) | Valor novo em `...\CurrentVersion\Run` ou arquivo em `Startup` | Sysmon 13 e 11 |
| Tarefa agendada (T1053.005) | Tarefa nova, muitas vezes com nome que imita o Windows | Security 4698, TaskScheduler 106 |
| Serviço (T1543.003) | Serviço novo apontando para `%TEMP%`, `ProgramData` ou um comando | System 7045, Security 4697 |
| Assinatura WMI (T1546.003) | Filtro + consumidor + vínculo | Sysmon 19, 20, 21 |

Serviços instalados são raros num servidor estável, o que torna a busca por **raridade** muito eficaz:

```text
index=wineventlog EventCode=7045
| stats count values(host) AS hosts BY ServiceName ImagePath
| where count < 3
```

## Escalada de privilégio (TA0004)

| Técnica | Rastro | Onde ver |
|---|---|---|
| Explorar falha local (T1068) | Processo de usuário comum gerando filho como `SYSTEM` | Sysmon 1 (`IntegrityLevel`, `User`) |
| Bypass do UAC (T1548.002) | `fodhelper.exe`, `computerdefaults.exe` ou `eventvwr.exe` com filho inesperado; chave em `HKCU\Software\Classes\ms-settings` | Sysmon 1 e 13 |
| Manipulação de token (T1134) | Processo com usuário diferente do pai | Sysmon 1, EDR |
| Sudo e setuid no Linux (T1548.003, T1548.001) | `sudo` inesperado, binário com bit SUID novo | auditd, `/var/log/auth.log` |

## Movimento lateral (TA0008)

Aqui o atacante usa credenciais roubadas para ir a outras máquinas. O segredo é olhar **logons entre hosts
internos** que não fazem sentido.

| Técnica | Rastro no destino |
|---|---|
| RDP (T1021.001) | 4624 com `LogonType=10`; 1149 no log `TerminalServices-RemoteConnectionManager` |
| SMB e compartilhamentos administrativos (T1021.002) | 4624 tipo 3 + 5140/5145 em `ADMIN$` ou `C$` |
| PsExec e similares (T1569.002) | Serviço `PSEXESVC` ou nome aleatório (7045), pipe nomeado (Sysmon 17/18) |
| WinRM (T1021.006) | `wsmprovhost.exe` iniciando processos |
| Pass-the-Hash (T1550.002) | 4624 tipo 3 com NTLM vindo de estação; na origem, 4624 tipo 9 com `LogonProcessName=seclogo` |

Uma busca simples e muito produtiva: **contas que logaram em muitas máquinas diferentes num intervalo curto**.

```text
index=wineventlog EventCode=4624 (LogonType=3 OR LogonType=10) NOT TargetUserName="*$"
| bin _time span=1h
| stats dc(host) AS destinos values(host) AS hosts BY _time TargetUserName IpAddress
| where destinos >= 5
```

## Comando e controle (TA0011)

| Técnica | Rastro |
|---|---|
| Protocolos web (T1071.001) | Conexões em intervalos regulares (beaconing), *user-agent* raro |
| DNS (T1071.004) | Subdomínios longos e aleatórios, volume alto de TXT |
| Canal cifrado (T1573) | TLS para IP sem domínio, certificado autoassinado |
| Ferramentas de acesso remoto (T1219) | AnyDesk, TeamViewer ou outro RMM onde não é padrão |
| Tunelamento (T1572) | SSH ou túneis HTTP saindo de servidores |

Beaconing aparece como **pouca variação** no intervalo entre conexões. Com logs de proxy:

```text
index=proxy
| sort 0 _time
| streamstats current=f last(_time) AS anterior BY src dest
| eval intervalo=_time-anterior
| stats count avg(intervalo) AS media stdev(intervalo) AS desvio BY src dest
| where count > 50 AND desvio < 5
```

## Exfiltração (TA0010)

Antes de sair, os dados normalmente são **juntados e compactados** (Collection, T1560.001). É a melhor hora de
pegar o atacante.

| Técnica | Rastro |
|---|---|
| Compactar com utilitário (T1560.001) | `7z.exe a -p`, `rar.exe a -hp`, arquivos grandes em `%TEMP%` ou `C:\PerfLogs` |
| Pelo canal de C2 (T1041) | Upload grande para o mesmo destino do beaconing |
| Para serviço de nuvem (T1567.002) | `rclone.exe`, uploads para Mega, Dropbox ou buckets |
| Por protocolo alternativo (T1048) | FTP, SFTP ou DNS saindo de servidor |

```text
index=sysmon EventCode=1
  (Image="*\\rclone.exe" OR CommandLine="* a -hp*" OR (Image="*\\7z*.exe" CommandLine="* -p*"))
| table _time host User Image CommandLine
```

## Mapeando o incidente no ATT&CK Navigator

O [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) pinta as técnicas na matriz. Use-o ao fim
de cada investigação para registrar o que o atacante fez e o que você conseguiu ver.

1. Abra o Navigator e crie uma camada nova (*Create New Layer* → *Enterprise*).
2. Para cada técnica confirmada, selecione a célula, dê uma cor e escreva no comentário a evidência
   (host, horário, evento).
3. Use cores com significado fixo. Por exemplo: **vermelho** = confirmado e não detectado, **laranja** =
   confirmado e detectado só depois, **verde** = detectado na hora.
4. Exporte a camada em JSON e anexe ao relatório do incidente.

O JSON é simples e pode ser gerado por script a partir das suas anotações:

```json
{
  "name": "Incidente 2026-034",
  "domain": "enterprise-attack",
  "techniques": [
    { "techniqueID": "T1566.001", "color": "#ff6666", "comment": "Anexo .docm recebido 08:12 UTC" },
    { "techniqueID": "T1053.005", "color": "#ffa500", "comment": "Tarefa \\OneDriveSync em WS-0231" },
    { "techniqueID": "T1486", "color": "#66cc66", "comment": "Alerta do EDR às 03:40 UTC" }
  ]
}
```

A camada mostra de imediato onde a detecção falhou: no exemplo, a entrega e a persistência só foram vistas na
análise posterior, e é ali que entram as próximas regras.

> Mantenha uma segunda camada com a **cobertura das suas regras**. Sobrepondo as duas (*Layer by operation*), você
> vê quais técnicas reais do incidente não tinham nenhuma detecção.
{: .prompt-tip }

## Teste seu conhecimento

1. O EDR mostra `excel.exe` → `cmd.exe` → `powershell.exe -enc ...`. Que táticas e técnicas estão envolvidas e
   qual log mostra o script decodificado?
2. Por que procurar serviços instalados raros (7045) funciona bem em servidores?
3. Antes de exfiltrar, o que costuma acontecer com os dados e qual evidência isso gera?

<details markdown="1">
<summary>Respostas</summary>

1. Execução: arquivo malicioso aberto pelo usuário (T1204.002), cmd (T1059.003) e PowerShell (T1059.001). O
   script decodificado aparece no evento 4104 do log `PowerShell/Operational`, com o Script Block Logging ativo.
2. Porque servidores estáveis quase nunca ganham serviços novos. Qualquer serviço que aparece em uma ou duas
   máquinas, principalmente apontando para pastas temporárias, merece análise.
3. Eles são juntados e compactados, muitas vezes com senha (T1560.001). Isso gera execução de `7z`/`rar` com
   `-p`/`-hp` e arquivos grandes em pastas temporárias, visíveis no Sysmon 1 e 11.

</details>

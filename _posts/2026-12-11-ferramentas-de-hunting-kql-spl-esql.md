---
title: "Ferramentas de hunting: a mesma caçada em KQL, SPL e ES|QL"
icone: toolbox
date: 2026-12-10 16:50:00 -0300
categories: [Blue Team, N2]
tags: [blue team, threat hunting, kql, splunk, elastic, sentinel, velociraptor]
description: "Onde cada plataforma se encaixa, o básico de KQL no Microsoft Sentinel e no Defender, três caçadas escritas nas três linguagens e as ferramentas de endpoint e rede que completam o kit."
image:
  path: /assets/img/posts/ferramentas-de-hunting-kql-spl-esql.webp
  alt: "Capa: Ferramentas de hunting: a mesma caçada em KQL, SPL e ES|QL"
---

O analista N2 raramente escolhe o SIEM: ele usa o que a empresa tem e, com frequência, precisa trabalhar em mais
de um. O bom é que a lógica de uma caçada é a mesma em qualquer plataforma: **filtrar, agrupar, contar e
comparar**. Esta aula mostra a mesma investigação escrita em três linguagens. O N1 já apresentou o
[SPL do Splunk](/posts/splunk-spl-para-investigacao/) e o [ES|QL do Elastic](/posts/elastic-stack-e-mini-hunting/),
então o foco aqui é o **KQL**, da Microsoft, e a tradução entre os três.

## Onde cada plataforma se encaixa

| Plataforma | Linguagem | Onde aparece | Ponto forte |
|---|---|---|---|
| Splunk | SPL | Empresas grandes, SOCs terceirizados | Flexibilidade e ecossistema de apps |
| Microsoft Sentinel e Defender XDR | KQL | Ambientes Microsoft 365 e Azure | Dados de identidade, e-mail e endpoint já integrados |
| Elastic | ES\|QL, KQL do Kibana, EQL | Open source, Security Onion, Wazuh (OpenSearch) | Custo, sequências com EQL |
| Wazuh / OpenSearch | DQL, PPL | Ambientes com orçamento curto | Agente com FIM e regras próprias |

> O nome confunde: o **KQL do Kibana** (*Kibana Query Language*) é só um filtro simples. O **KQL da Microsoft**
> (*Kusto Query Language*) é uma linguagem completa, com agregações, junções e funções.
{: .prompt-warning }

## KQL (Kusto) em 5 minutos

Uma consulta KQL é uma **tabela** seguida de operadores ligados por `|`, executados em ordem.

| Operador | Faz | SPL equivalente |
|---|---|---|
| `where` | Filtra linhas | `search` / `where` |
| `project` | Escolhe colunas | `table` / `fields` |
| `extend` | Cria coluna calculada | `eval` |
| `summarize ... by` | Agrega | `stats ... by` |
| `join` | Junta duas tabelas | `join` |
| `order by`, `top` | Ordena | `sort` |
| `bin(Timestamp, 1h)` | Agrupa o tempo | `bin _time span=1h` |

Operadores de texto importantes: `has` (palavra inteira, rápido, usa índice), `contains` (qualquer trecho,
mais lento), `in~` e `=~` (sem diferenciar maiúsculas), `has_any` (qualquer item de uma lista).

As tabelas mais usadas em hunting:

| Tabela | Onde | Conteúdo |
|---|---|---|
| `DeviceProcessEvents` | Defender XDR / Sentinel | Processos (equivale ao Sysmon 1) |
| `DeviceNetworkEvents` | Defender XDR / Sentinel | Conexões por processo |
| `DeviceLogonEvents` | Defender XDR / Sentinel | Logons nas máquinas |
| `SecurityEvent` | Sentinel | Log de segurança do Windows (4624, 4625, 4688...) |
| `SigninLogs` | Sentinel | Logins no Entra ID |
| `EmailEvents` | Defender XDR | E-mails recebidos e o que foi feito com eles |

## Caçada 1: PowerShell codificado, agrupado por processo pai

**KQL (Defender XDR):**

```text
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-encodedcommand", "-ec ")
| summarize Execucoes = count(), Hosts = dcount(DeviceName) by InitiatingProcessFileName
| order by Execucoes asc
```

**SPL (Sysmon):**

```text
index=sysmon EventCode=1 earliest=-7d (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
  (CommandLine="*-enc*" OR CommandLine="*-ec *")
| stats count AS execucoes dc(host) AS hosts BY ParentImage
| sort execucoes
```

**ES|QL (Elastic, campos ECS):**

```text
FROM logs-*
| WHERE @timestamp > NOW() - 7 days
  AND process.name IN ("powershell.exe", "pwsh.exe")
  AND (TO_LOWER(process.command_line) LIKE "*-enc*" OR TO_LOWER(process.command_line) LIKE "*-ec *")
| STATS execucoes = COUNT(*), hosts = COUNT_DISTINCT(host.name) BY process.parent.name
| SORT execucoes ASC
```

> No ES|QL o `LIKE` diferencia maiúsculas de minúsculas. Por isso o `TO_LOWER`. No KQL, `has_any` já ignora a
> diferença; no SPL, a busca por texto também.
{: .prompt-tip }

## Caçada 2: força bruta seguida de sucesso

Uma origem com muitas falhas que depois consegue entrar. É o padrão de *password spraying* ou força bruta bem
sucedida.

**KQL (Sentinel, `SecurityEvent`):**

```text
let janela = 1h;
let falhas = SecurityEvent
  | where TimeGenerated > ago(1d) and EventID == 4625
  | summarize Falhas = count(), Contas = dcount(TargetUserName) by IpAddress, bin(TimeGenerated, janela)
  | where Falhas >= 20;
SecurityEvent
| where TimeGenerated > ago(1d) and EventID == 4624 and LogonType in (3, 10)
| summarize PrimeiroSucesso = min(TimeGenerated) by IpAddress, TargetUserName
| join kind=inner falhas on IpAddress
| where PrimeiroSucesso > TimeGenerated
| project IpAddress, TargetUserName, Falhas, Contas, PrimeiroSucesso
```

**SPL:**

```text
index=wineventlog (EventCode=4625 OR (EventCode=4624 (LogonType=3 OR LogonType=10))) earliest=-1d
| eval falha=if(EventCode=4625,1,0), sucesso=if(EventCode=4624,1,0)
| stats sum(falha) AS falhas dc(eval(if(falha=1,TargetUserName,null()))) AS contas
        min(eval(if(falha=1,_time,null()))) AS primeira_falha
        min(eval(if(sucesso=1,_time,null()))) AS primeiro_sucesso
        values(eval(if(sucesso=1,TargetUserName,null()))) AS contas_com_sucesso
  BY IpAddress
| where falhas >= 20 AND primeiro_sucesso > primeira_falha
```

**EQL (Elastic), que é feito para sequências:**

```text
sequence by source.ip with maxspan=1h
  [authentication where event.outcome == "failure"] with runs=20
  [authentication where event.outcome == "success"]
```

O EQL expressa "isto, depois aquilo" de forma muito mais direta. Vale aprender quando o assunto é sequência.

## Caçada 3: processo raro fazendo conexão de saída

**KQL:**

```text
DeviceNetworkEvents
| where Timestamp > ago(7d) and RemoteIPType == "Public"
| summarize Hosts = dcount(DeviceName), Destinos = make_set(RemoteUrl, 10) by InitiatingProcessFolderPath
| where Hosts <= 2
| order by Hosts asc
```

**SPL (Sysmon 3):**

```text
index=sysmon EventCode=3 earliest=-7d
  NOT (DestinationIp="10.*" OR DestinationIp="192.168.*" OR DestinationIp="172.16.*" OR DestinationIp="127.*")
| stats dc(host) AS hosts values(DestinationHostname) AS destinos BY Image
| where hosts <= 2
```

**ES|QL:**

```text
FROM logs-*
| WHERE @timestamp > NOW() - 7 days AND event.category == "network"
  AND NOT CIDR_MATCH(destination.ip, "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
| STATS hosts = COUNT_DISTINCT(host.name), destinos = VALUES(destination.domain) BY process.executable
| WHERE hosts <= 2
```

> A busca em SPL usa `172.16.*` só por simplicidade: a faixa privada vai de 172.16.0.0 a 172.31.255.255. Em
> produção, use `cidrmatch("172.16.0.0/12", DestinationIp)`.
{: .prompt-info }

## Além do SIEM

O SIEM só tem o que foi enviado para ele. Algumas ferramentas completam a caçada:

| Ferramenta | Para quê |
|---|---|
| **Velociraptor** | Perguntas ao vivo para milhares de endpoints (VQL): "quem tem este arquivo?", "que tarefas agendadas existem?" |
| **osquery** | O sistema operacional como tabelas SQL: `SELECT * FROM startup_items;` |
| **Zeek** | Logs de rede ricos (conn, dns, http, ssl, files) a partir do tráfego |
| **RITA** | Lê logs do Zeek e aponta beaconing, DNS suspeito e conexões longas |
| **Jupyter + pandas** | Análises que o SIEM não faz bem: estatística, gráficos, junção com planilhas |

Exemplo de pergunta em VQL ao Velociraptor, buscando executáveis em pastas de usuário criados na última semana:

```sql
SELECT FullPath, Size, Mtime
FROM glob(globs="C:/Users/*/AppData/**/*.exe")
WHERE Mtime > now() - 7 * 86400
```

## Teste seu conhecimento

1. Qual a diferença entre o KQL do Kibana e o KQL da Microsoft?
2. No KQL, quando preferir `has` em vez de `contains`?
3. Que linguagem do Elastic é a mais adequada para "20 falhas e depois um sucesso"?

<details markdown="1">
<summary>Respostas</summary>

1. O do Kibana é um filtro simples de busca. O da Microsoft (Kusto) é uma linguagem completa de consulta, com
   agregação, junção e funções.
2. Quando você procura uma palavra ou termo inteiro: o `has` usa o índice e é bem mais rápido. Use `contains` só
   quando precisar casar um trecho no meio de uma palavra.
3. O EQL, com `sequence ... with maxspan` e `with runs`, feito justamente para sequências de eventos.

</details>

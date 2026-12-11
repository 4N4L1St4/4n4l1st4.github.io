---
title: "Elastic Stack para o Blue Team: ingestão, KQL, ES|QL e mini-hunting"
icone: database
date: 2026-12-11 10:10:00 -0300
categories: [Blue Team, N1]
tags: [blue team, elastic, kibana, kql, esql, hunting]
description: "Como os logs entram no Elastic, o padrão de campos ECS, buscas com KQL e ES|QL e um roteiro de mini-hunting guiado pelo MITRE ATT&CK."
image:
  path: /assets/img/posts/elastic-stack-e-mini-hunting.webp
  alt: "Capa: Elastic Stack para o Blue Team: ingestão, KQL, ES|QL e mini-hunting"
---

O **Elastic Stack** (antigo "ELK": Elasticsearch, Logstash e Kibana) é a base de vários SIEMs, incluindo o
Elastic Security, o Security Onion e o próprio Wazuh, que usa um derivado do OpenSearch. Saber buscar nele é uma
habilidade que você leva para muitas ferramentas.

## As peças

| Peça | Função |
|---|---|
| **Elastic Agent / Beats** | Coletam logs nos hosts (Windows, Linux, Sysmon, auditd) |
| **Logstash** | Pipeline opcional: recebe, transforma e enriquece logs (syslog de firewall, por exemplo) |
| **Elasticsearch** | Indexa e armazena; responde às buscas |
| **Kibana** | Interface: Discover, dashboards, Security (alertas, casos, timeline) |

Para um laboratório rápido, a Elastic oferece um script que sobe Elasticsearch e Kibana em Docker:

```bash
curl -fsSL https://elastic.co/start-local | sh
```

## Ingestão com Logstash (exemplo SSH)

Quando a fonte manda texto puro, o **grok** transforma a linha em campos:

```text
input  { file { path => "/var/log/auth.log" start_position => "beginning" } }

filter {
  grok {
    match => { "message" => "sshd\[%{POSINT:[process][pid]}\]: Failed password for (invalid user )?%{USERNAME:[user][name]} from %{IP:[source][ip]} port %{INT:[source][port]}" }
    add_field => { "[event][outcome]" => "failure" }
  }
}

output { elasticsearch { hosts => ["https://localhost:9200"] index => "lab-auth" user => "elastic" password => "${ES_PWD}" ssl_certificate_authorities => ["/etc/logstash/ca.crt"] } }
```

Repare que os campos usam o padrão **ECS** (*Elastic Common Schema*): `source.ip`, `user.name`, `event.outcome`.
Quando todas as fontes seguem o ECS, a mesma busca funciona para SSH, VPN e Windows.

> Na prática, prefira as **integrações prontas** do Elastic Agent (System, Windows, Sysmon, Fortinet…): elas
> já fazem o parsing para ECS. Grok próprio é para fontes sem integração.
{: .prompt-tip }

## KQL: o filtro do dia a dia

| Busca | KQL |
|---|---|
| Falhas de login | `event.outcome : "failure" and event.category : "authentication"` |
| Logon RDP no Windows | `event.code : "4624" and winlog.event_data.LogonType : "10"` |
| PowerShell codificado | `process.name : "powershell.exe" and process.command_line : *-enc*` |
| Office criando processos | `process.parent.name : ("WINWORD.EXE" or "EXCEL.EXE") ` |
| Excluir ruído | `... and not user.name : "svc_backup"` |

## ES|QL: quando precisa agregar

O **ES\|QL** é a linguagem em *pipeline* do Elastic (parecida com a SPL do Splunk). É nela que se conta, agrupa e
filtra por resultado:

```text
FROM logs-*
| WHERE event.code == "4625"
| STATS falhas = COUNT(*), contas = COUNT_DISTINCT(user.name) BY source.ip
| WHERE contas >= 10
| SORT falhas DESC
```

```text
FROM logs-windows.sysmon_operational-*
| WHERE event.code == "1"
| STATS maquinas = COUNT_DISTINCT(host.name) BY process.executable
| WHERE maquinas <= 2
| SORT maquinas
```

## Mini-hunting guiado pelo ATT&CK

Um **mini-hunting** é uma caçada curta (uma ou duas horas) focada em poucas técnicas. É um ótimo hábito semanal.
Veja o método completo no post de [threat hunting](/posts/threat-hunting/).

| Técnica | Pergunta | Busca (KQL) |
|---|---|---|
| T1059.001 PowerShell | Há PowerShell codificado ou baixando conteúdo? | `process.name : "powershell.exe" and process.command_line : (*-enc* or *DownloadString* or *IEX*)` |
| T1036 Masquerading | Binários com nome de sistema fora de `System32`? | `process.name : ("svchost.exe" or "lsass.exe") and not process.executable : C\:\\Windows\\System32\\*` |
| T1547.001 Run keys | Novos valores em chaves Run? | `event.code : "13" and registry.path : *CurrentVersion\\Run*` |
| T1110 Força bruta | Origens com muitas falhas? | ES\|QL da seção anterior |

Para cada caçada, registre: técnica, consulta, período, achados e a regra criada (ou o motivo para não criar).
Com o tempo, isso vira o mapa de cobertura do seu SOC.

## Teste seu conhecimento

1. Qual a vantagem de todas as fontes usarem o padrão ECS?
2. Quando usar KQL e quando usar ES|QL?
3. Como procurar `svchost.exe` fora do lugar certo?

<details markdown="1">
<summary>Respostas</summary>

1. Uma única busca ou regra (por exemplo, por `source.ip`) funciona para todas as fontes.
2. KQL para filtrar eventos; ES|QL quando é preciso agregar, contar ou filtrar pelo resultado de uma contagem.
3. Filtrando `process.name : "svchost.exe"` e excluindo `process.executable` em `C:\Windows\System32\`.

</details>

---
title: "Splunk na prática: SPL para investigação"
icone: magnifying-glass
date: 2026-12-11 10:00:00 -0300
categories: [Blue Team, N1]
tags: [blue team, splunk, spl, siem, investigação]
description: "Arquitetura básica do Splunk e os comandos de SPL mais usados por analistas: filtros, stats, timechart, eval, rex, transaction e buscas prontas para investigação."
image:
  path: /assets/img/posts/splunk-spl-para-investigacao.webp
  alt: "Capa: Splunk na prática: SPL para investigação"
---

O **Splunk** é um dos SIEMs mais usados no mercado, e sua linguagem de busca, a **SPL**, aparece em muitas vagas
de SOC. A lógica é a de um *pipeline*: cada comando recebe o resultado do anterior, separado por `|`.

## Peças da arquitetura

| Componente | Função |
|---|---|
| **Universal Forwarder** | Agente leve que envia logs |
| **Indexer** | Recebe, processa e armazena em **índices** |
| **Search Head** | Interface de busca, dashboards e alertas |
| **Deployment Server** | Distribui configuração para os forwarders |

Para estudar, o **Splunk Enterprise** pode ser instalado com licença gratuita (com limite diário de volume) e há
cursos gratuitos e o dataset **Boss of the SOC (BOTS)** para praticar investigação.

## Anatomia de uma busca

```text
index=wineventlog sourcetype=WinEventLog:Security EventCode=4625      ← filtro (quanto mais cedo, mais rápido)
| stats count dc(TargetUserName) as usuarios by IpAddress             ← agregação
| where usuarios >= 10                                                ← condição
| sort - count                                                        ← ordenação
```

Regras de ouro: **sempre** informe `index=` e o intervalo de tempo; filtre o máximo possível **antes** do primeiro `|`.

## Comandos essenciais

| Comando | Para quê | Exemplo |
|---|---|---|
| `stats` | Contar e agregar | `stats count values(dest) by user` |
| `table` | Escolher colunas | `table _time host user CommandLine` |
| `sort` | Ordenar | `sort - count` |
| `dedup` | Remover repetidos | `dedup user host` |
| `where` | Filtrar por expressão | `where count > 50` |
| `eval` | Criar campos | `eval horas=round(duracao/3600,1)` |
| `rex` | Extrair com regex | `rex field=_raw "user=(?<usuario>\S+)"` |
| `timechart` | Série temporal | `timechart span=1h count by action` |
| `top` / `rare` | Mais e menos frequentes | `rare limit=20 Image` |
| `transaction` | Agrupar eventos em sessões | `transaction user maxspan=10m` |
| `lookup` | Enriquecer com tabela | `lookup ativos.csv ip as src_ip OUTPUT dono` |
| `iplocation` | Geolocalizar IP | `iplocation src_ip` |

Funções úteis do `stats`: `count`, `dc()` (valores distintos), `values()`, `min()`, `max()`, `earliest()`, `latest()`.

## Buscas prontas para investigar

**Força bruta e spray:**

```text
index=wineventlog EventCode=4625
| stats count dc(TargetUserName) as usuarios values(TargetUserName) as contas by IpAddress
| where count > 20
| sort - count
```

**Logon com sucesso depois de falhas (mesma origem):**

```text
index=wineventlog (EventCode=4625 OR EventCode=4624) IpAddress!="-"
| eval resultado=if(EventCode=4624,"ok","falha")
| stats count(eval(resultado="falha")) as falhas count(eval(resultado="ok")) as sucessos values(TargetUserName) as contas by IpAddress
| where falhas > 10 AND sucessos > 0
```

**Processos raros no parque (Sysmon):**

```text
index=sysmon EventCode=1
| stats dc(host) as maquinas count by Image
| where maquinas <= 2
| sort maquinas
```

**Volume enviado para fora por usuário (proxy):**

```text
index=proxy NOT (dest_ip=10.0.0.0/8 OR dest_ip=172.16.0.0/12 OR dest_ip=192.168.0.0/16)
| stats sum(bytes_out) as enviado by user
| eval MB=round(enviado/1024/1024,1)
| sort - MB | head 10
```

**Linha do tempo de um host durante o incidente:**

```text
index=* host="ESTACAO-15" earliest="12/10/2026:09:00:00" latest="12/10/2026:10:00:00"
| table _time index sourcetype EventCode user Image CommandLine dest_ip
| sort _time
```

> `index=*` é útil para montar a linha do tempo de um host específico num período curto, mas é caro. Nunca use
> em buscas agendadas ou com intervalo longo.
{: .prompt-warning }

## De busca para alerta

Uma busca que encontra algo ruim pode virar alerta: *Save As → Alert*, com agendamento (por exemplo, a cada 15
minutos olhando os últimos 15), condição (`número de resultados > 0`) e ação (e-mail, webhook, caso no SOAR).
Teste a busca em 30 dias de histórico antes de salvar, para estimar quantos falsos positivos ela vai gerar.

## Teste seu conhecimento

1. Por que filtrar antes do primeiro `|` deixa a busca mais rápida?
2. Qual comando conta valores distintos de um campo?
3. Como encontrar executáveis que rodaram em poucas máquinas?

<details markdown="1">
<summary>Respostas</summary>

1. Porque o filtro inicial é aplicado nos índices; os comandos depois do `|` processam o que já foi trazido.
2. `stats dc(campo)`.
3. `stats dc(host) as maquinas by Image` e filtrar `where maquinas <= N`.

</details>

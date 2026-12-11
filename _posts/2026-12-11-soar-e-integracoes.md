---
title: "SOAR e integrações: automatizando a resposta com segurança"
icone: gears
date: 2026-12-10 15:20:00 -0300
categories: [Blue Team, N1]
tags: [blue team, soar, automação, webhook, api, playbook]
description: "Como ferramentas de segurança conversam (syslog, API, webhook), o que é um SOAR, o que vale a pena automatizar e um exemplo de fluxo de enriquecimento e contenção."
image:
  path: /assets/img/posts/soar-e-integracoes.webp
  alt: "Capa: SOAR e integrações: automatizando a resposta com segurança"
---

Um SOC recebe alertas de muitas ferramentas, e o analista gasta boa parte do tempo copiando dados de uma tela
para outra: pega o IP, consulta reputação, procura no SIEM, abre ticket. **SOAR** (*Security Orchestration,
Automation and Response*) é a plataforma que faz essa ponte e executa os passos repetitivos de um
[playbook](/posts/playbooks-de-resposta/).

## Como as ferramentas conversam

| Método | Direção | Uso típico |
|---|---|---|
| **Syslog** | Ferramenta → SIEM | Firewall, switch e Linux enviando logs |
| **Agente** | Host → plataforma | EDR, Wazuh, Elastic Agent |
| **API REST** | Sob demanda, nos dois sentidos | Consultar reputação, isolar máquina, bloquear IP |
| **Webhook** | Evento → URL | O SIEM avisa o SOAR assim que um alerta dispara |
| **Feeds (STIX/TAXII, listas)** | Inteligência → controles | IOCs indo para firewall, proxy e SIEM |

## O que é um SOAR

- **Orquestração:** coordena várias ferramentas num fluxo (SIEM → sandbox → EDR → firewall → ticket).
- **Automação:** executa passos sem intervenção humana.
- **Resposta e gestão de casos:** registra o incidente, evidências e decisões.

Exemplos: Splunk SOAR, Cortex XSOAR, Microsoft Sentinel (automação com Logic Apps) e, open source, **Shuffle**
e **TheHive + Cortex**. Ferramentas de automação genéricas, como **n8n**, também são usadas em ambientes menores.

## O que automatizar (e o que não)

| Automatize sem medo | Automatize com aprovação humana | Deixe para o humano |
|---|---|---|
| Enriquecer IOCs (reputação, WHOIS, geolocalização) | Isolar estação | Isolar servidor crítico |
| Buscar o mesmo IOC no SIEM e no EDR | Desabilitar conta de usuário comum | Desabilitar conta de executivo ou de serviço |
| Abrir e preencher ticket | Bloquear domínio em todo o proxy | Decidir comunicar clientes ou autoridades |
| Extrair anexos e URLs de e-mail reportado | Remover e-mail de todas as caixas | Encerrar incidente grave |

A regra geral: **quanto maior o impacto de um erro, mais humano no fluxo**. Uma automação que bloqueia o IP do
próprio gateway de e-mail por engano derruba a empresa.

## Exemplo de fluxo: força bruta na VPN

```text
[SIEM] alerta: 30 falhas de login na VPN do IP X em 10 min
   │ webhook
   ▼
[SOAR] 1. enriquecer X: reputação (AbuseIPDB/VT), país, ASN, se é IP da empresa ou de parceiro
       2. buscar no SIEM: houve login com SUCESSO de X? quais contas foram tentadas?
       3. decidir:
          ├─ X é interno ou de parceiro ──────────────> ticket para o N1 avaliar (sem bloqueio)
          ├─ externo e SEM sucesso ───────────────────> bloquear X por 24 h no firewall + ticket informativo
          └─ externo e COM sucesso ───────────────────> abrir incidente ALTO + pedir aprovação para
                                                        desabilitar a conta e revogar sessões
       4. registrar tudo no caso (dados, decisões, quem aprovou)
```

O Wazuh já faz uma parte disso sozinho com o **Active Response** (bloqueio automático de IP após uma regra), e o
SOAR acrescenta enriquecimento, decisão e registro.

## Uma integração mínima em Python

Um serviço que recebe o webhook do SIEM e enriquece o IP antes de abrir o ticket:

```python
#!/usr/bin/env python3
"""Recebe alertas por webhook e enriquece o IP de origem (exemplo de laboratório)."""
import ipaddress
import os

import requests
from flask import Flask, abort, request

app = Flask(__name__)
TOKEN = os.environ["WEBHOOK_TOKEN"]          # o SIEM envia este token no cabeçalho

def reputacao(ip: str) -> dict:
    r = requests.get("https://api.abuseipdb.com/api/v2/check",
                     params={"ipAddress": ip, "maxAgeInDays": 90},
                     headers={"Key": os.environ["ABUSEIPDB_KEY"], "Accept": "application/json"},
                     timeout=15)
    r.raise_for_status()
    d = r.json()["data"]
    return {"score": d["abuseConfidenceScore"], "pais": d.get("countryCode"), "isp": d.get("isp")}

@app.post("/alerta")
def alerta():
    if request.headers.get("X-Token") != TOKEN:
        abort(401)
    dados = request.get_json(force=True)
    ip = dados.get("srcip", "")
    try:
        publico = ipaddress.ip_address(ip).is_global
    except ValueError:
        abort(400)
    info = reputacao(ip) if publico else {"score": 0, "pais": "interno"}
    print(f"[ticket] {dados.get('regra')} | {ip} | {info}")   # aqui entraria a API do sistema de tickets
    return {"ok": True, "enriquecimento": info}

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
```

> Um receptor de webhook é uma porta de entrada: exija **autenticação** (token ou assinatura HMAC), valide a
> entrada, rode atrás de HTTPS e nunca execute comandos montados com dados do alerta.
{: .prompt-warning }

## Métricas que mostram o valor

- **MTTA / MTTR:** tempo até alguém olhar e até resolver, antes e depois da automação.
- Alertas fechados automaticamente como benignos (e a taxa de erro dessas decisões).
- Horas de analista economizadas por semana.

## Teste seu conhecimento

1. Qual a diferença entre webhook e consulta por API?
2. Por que não automatizar o isolamento de servidores críticos?
3. Que cuidado de segurança é obrigatório num receptor de webhook?

<details markdown="1">
<summary>Respostas</summary>

1. O webhook é empurrado pela origem quando o evento acontece; a API é consultada sob demanda por quem precisa do dado.
2. Porque um falso positivo pararia o negócio; o custo do erro exige decisão humana.
3. Autenticar quem envia (token ou HMAC), validar os dados recebidos e não usá-los para montar comandos.

</details>

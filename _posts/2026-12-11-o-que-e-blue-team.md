---
title: "O que é Blue Team: funções, ciclo de trabalho e ferramentas"
icone: user-shield
date: 2026-12-10 12:00:00 -0300
categories: [Blue Team, N1]
tags: [blue team, soc, csirt, carreira]
description: "Quem defende a organização, como o trabalho é dividido entre SOC, CSIRT e engenharia, e quais ferramentas e frameworks sustentam a defesa."
image:
  path: /assets/img/posts/o-que-e-blue-team.webp
  alt: "Capa: O que é Blue Team: funções, ciclo de trabalho e ferramentas"
---

O **Blue Team** é o time que defende a organização: monitora, detecta, responde e melhora as defesas continuamente.
Enquanto o Red Team pensa como o atacante para encontrar falhas, o Blue Team precisa acertar **todos os dias**,
porque basta um descuido para o atacante entrar.

## As funções dentro do Blue Team

"Blue Team" é um guarda-chuva. Na prática, o trabalho se divide assim:

| Função | O que faz no dia a dia |
|---|---|
| **Analista SOC N1** | Triagem de alertas: separa falso positivo de incidente, coleta contexto, escala |
| **Analista SOC N2** | Investiga a fundo, correlaciona fontes, contém incidentes, ajusta regras |
| **Analista SOC N3 / especialista** | Casos complexos, forense, threat hunting, cria detecções e treina o time |
| **CSIRT / resposta a incidentes** | Coordena a resposta em incidentes graves: contenção, erradicação, comunicação |
| **Threat hunter** | Procura ameaças que **não** geraram alerta, partindo de hipóteses |
| **Engenharia de detecção** | Escreve e mantém as regras do SIEM/EDR e mede a cobertura (ex.: no MITRE ATT&CK) |
| **Engenharia de segurança** | Implanta e mantém as ferramentas: SIEM, EDR, firewall, proxy, e-mail |
| **Forense e análise de malware** | Reconstrói o que aconteceu a partir de disco, memória e amostras |

Em empresas menores, uma ou duas pessoas fazem tudo isso. Conhecer as funções ajuda a planejar a carreira.

## O ciclo de trabalho

```text
  Preparar ──> Monitorar ──> Detectar ──> Responder ──> Recuperar
     ^                                                    │
     └──────────────── Aprender e melhorar <──────────────┘
```

1. **Preparar:** inventário de ativos, logs habilitados, ferramentas, playbooks e pessoas treinadas.
2. **Monitorar:** coletar eventos de rede, endpoints, nuvem e aplicações num lugar central (SIEM).
3. **Detectar:** regras, correlações e anomalias transformam eventos em alertas.
4. **Responder:** triagem, investigação, contenção (isolar máquina, bloquear conta ou IP).
5. **Recuperar:** restaurar serviços e dados com segurança.
6. **Aprender:** toda investigação deve gerar melhoria: uma regra nova, um log que faltou, um controle a mais.

> Um Blue Team maduro mede o próprio desempenho. Os indicadores clássicos são **MTTD** (tempo médio para
> detectar) e **MTTR** (tempo médio para responder). Se ninguém mede, ninguém sabe se está melhorando.
{: .prompt-tip }

## Ferramentas por categoria

| Categoria | Para que serve | Exemplos (livres e comerciais) |
|---|---|---|
| SIEM | Centraliza e correlaciona logs | Wazuh, Elastic, Splunk, Microsoft Sentinel, QRadar |
| EDR/XDR | Visibilidade e resposta nos endpoints | Microsoft Defender, CrowdStrike, SentinelOne |
| NDR/IDS | Análise do tráfego de rede | Zeek, Suricata, Security Onion |
| SOAR | Automatiza a resposta | Shuffle, Cortex XSOAR, Tines |
| Forense | Disco e memória | Autopsy, Volatility, KAPE, Velociraptor |
| Vulnerabilidades | Encontrar falhas antes do atacante | OpenVAS, Nessus, Qualys |
| Inteligência | Contexto sobre ameaças | MISP, OpenCTI, VirusTotal |

Para estudar, dá para montar quase tudo com ferramentas gratuitas: **Wazuh** ou **Elastic** como SIEM,
**Sysmon** nos Windows, **Zeek/Suricata** na rede (ou tudo junto no **Security Onion**).

## Relação com os outros times

- **Red Team:** simula ataques reais para testar a defesa. O relatório dele é matéria-prima para o Blue Team.
- **Purple Team:** Red e Blue trabalhando **juntos**: o Red executa uma técnica, o Blue verifica se detectou e
  ajusta na hora. É a forma mais rápida de melhorar detecções.
- **White Team:** define regras, escopo e arbitra os exercícios.

## Frameworks que guiam o trabalho

- **MITRE ATT&CK:** catálogo de técnicas de ataque, usado para medir a cobertura de detecção.
- **NIST SP 800-61:** guia de resposta a incidentes.
- **NIST CSF 2.0:** organiza o programa de segurança em Governar, Identificar, Proteger, Detectar, Responder e Recuperar.
- **CIS Controls v8:** lista priorizada de controles práticos.

## Por onde começar

1. Domine os [Fundamentos](/trilha/#fundamentos): redes, protocolos, sistemas.
2. Aprenda a **ler logs** do Windows e do Linux.
3. Monte um laboratório com um SIEM gratuito e gere seus próprios eventos.
4. Pratique em plataformas como **TryHackMe** (trilha SOC Level 1), **LetsDefend**, **CyberDefenders** e
   **Blue Team Labs Online**.
5. Certificações de entrada comuns: CompTIA Security+, CompTIA CySA+, BTL1.

## Teste seu conhecimento

1. Qual a diferença entre o trabalho de um analista SOC N1 e o de um threat hunter?
2. Um teste de invasão é uma atividade típica de qual time?
3. O que significam MTTD e MTTR?

<details markdown="1">
<summary>Respostas</summary>

1. O N1 reage aos alertas que chegam. O threat hunter procura ameaças que não geraram alerta, a partir de hipóteses.
2. Red Team (ou de pentesters). O Blue Team usa o resultado para melhorar as defesas.
3. Tempo médio para detectar e tempo médio para responder a um incidente.

</details>

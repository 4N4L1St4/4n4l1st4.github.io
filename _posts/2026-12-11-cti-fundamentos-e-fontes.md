---
title: "Threat Intelligence para o SOC: ciclo, tipos e fontes abertas"
icone: satellite-dish
date: 2026-12-10 17:00:00 -0300
categories: [Blue Team, N2]
tags: [blue team, cti, threat intelligence, osint, stix, tlp]
description: "O que é inteligência (e o que é só dado), o ciclo de inteligência, os quatro tipos de CTI, o Modelo Diamante, STIX/TAXII e TLP, e as fontes abertas que um SOC usa todo dia."
image:
  path: /assets/img/posts/cti-fundamentos-e-fontes.webp
  alt: "Capa: Threat Intelligence para o SOC: ciclo, tipos e fontes abertas"
---

Um feed com 50 mil IPs "maliciosos" não é inteligência: é dado. **Cyber Threat Intelligence (CTI)** é o
resultado de coletar, analisar e contextualizar informação sobre ameaças para **ajudar alguém a tomar uma
decisão**: bloquear, priorizar um patch, criar uma regra, investir em um controle. Se não muda nenhuma decisão,
não é inteligência.

Para o Blue Team, CTI responde perguntas como: quem ataca o nosso setor, com que técnicas, e o que precisamos
detectar primeiro?

## Dado, informação e inteligência

| Nível | Exemplo |
|---|---|
| Dado | `198.51.100.23` |
| Informação | `198.51.100.23` foi visto distribuindo um infostealer na semana passada |
| Inteligência | Esse infostealer está sendo usado contra empresas do nosso setor via anúncios falsos de software; nossos usuários podem instalar programas, então priorizamos a regra de execução a partir de `Downloads` e o bloqueio de domínios recém-registrados |

## O ciclo de inteligência

1. **Planejamento e direção.** Definir o que a organização precisa saber. Essas perguntas são os **PIRs**
   (*Priority Intelligence Requirements*), por exemplo: "que grupos de ransomware atacam hospitais no Brasil e
   como eles entram?".
2. **Coleta.** Reunir dados de fontes internas (incidentes, logs, e-mails reportados) e externas (feeds,
   relatórios, comunidades).
3. **Processamento.** Normalizar, remover duplicados, traduzir, extrair indicadores.
4. **Análise.** Juntar as peças, avaliar a confiança, responder ao PIR.
5. **Disseminação.** Entregar no formato certo para cada público.
6. **Feedback.** Perguntar se ajudou e ajustar os PIRs.

Sem o passo 1, o time coleta tudo e não responde nada.

## Os quatro tipos de CTI

| Tipo | Público | Pergunta | Exemplo de entrega | Validade |
|---|---|---|---|---|
| **Estratégica** | Diretoria | Qual o risco para o negócio? | Relatório trimestral de tendências do setor | Meses |
| **Operacional** | Gestão do SOC, IR | Que campanha está ativa e como funciona? | Alerta sobre campanha de phishing em curso | Semanas |
| **Tática** | Analistas, engenharia de detecção | Que TTPs o adversário usa? | Lista de técnicas ATT&CK de um grupo | Meses |
| **Técnica** | SIEM, firewall, EDR | Que indicadores bloquear? | IPs, domínios, hashes | Horas a dias |

A CTI técnica é a mais fácil de consumir e a que envelhece mais rápido. A tática é a que mais melhora o SOC,
porque vira detecção de comportamento.

## O Modelo Diamante

O **Diamond Model** descreve cada evento de intrusão por quatro vértices ligados entre si:

```text
            Adversário
             /      \
 Infraestrutura ---- Capacidade
             \      /
              Vítima
```

- **Adversário:** quem (grupo, operador).
- **Capacidade:** o que usa (malware, exploit, técnica).
- **Infraestrutura:** por onde (IPs, domínios, servidores de C2).
- **Vítima:** quem foi atacado (organização, pessoa, ativo).

O valor prático está no **pivô**: a partir de um vértice conhecido você descobre os outros. Um domínio de C2
(infraestrutura) leva, via DNS passivo, a outros domínios no mesmo IP; um deles aparece em um relatório sobre o
grupo X (adversário); os relatórios do grupo X mostram as técnicas (capacidade) que você deve caçar.

## Padrões de compartilhamento

- **STIX 2.1:** formato JSON para descrever inteligência: `indicator`, `malware`, `threat-actor`,
  `attack-pattern`, `campaign` e os relacionamentos entre eles.
- **TAXII 2.1:** protocolo (API HTTPS) para publicar e consumir coleções STIX.
- **TLP 2.0** (*Traffic Light Protocol*): diz com quem a informação pode ser compartilhada.

| Rótulo | Pode compartilhar com |
|---|---|
| `TLP:RED` | Só os presentes na reunião ou destinatários nomeados |
| `TLP:AMBER+STRICT` | Só dentro da sua organização |
| `TLP:AMBER` | Sua organização e clientes que precisam saber para se proteger |
| `TLP:GREEN` | A comunidade (setor, parceiros), mas não publicamente |
| `TLP:CLEAR` | Qualquer pessoa |

Respeitar o TLP é o que mantém você recebendo informação das comunidades.

## Fontes abertas que o SOC usa todo dia

| Fonte | Para que serve |
|---|---|
| [VirusTotal](https://www.virustotal.com/) | Reputação de hash, URL, domínio e IP; relações entre eles |
| [AbuseIPDB](https://www.abuseipdb.com/) | Denúncias da comunidade sobre IPs (varredura, força bruta, spam) |
| [GreyNoise](https://viz.greynoise.io/) | Separa o "ruído da internet" (scanners em massa) de tráfego direcionado |
| [abuse.ch](https://abuse.ch/) | URLhaus (URLs de malware), MalwareBazaar (amostras), ThreatFox (IOCs), Feodo Tracker (C2 de botnets) |
| [AlienVault OTX](https://otx.alienvault.com/) | "Pulses" da comunidade com IOCs de campanhas |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Vulnerabilidades exploradas de verdade: a lista para priorizar patch |
| [Shodan](https://www.shodan.io/) e [Censys](https://search.censys.io/) | O que a sua empresa (e o C2 do atacante) expõe na internet |
| [crt.sh](https://crt.sh/) | Certificados emitidos: descobre subdomínios e domínios imitando sua marca |
| [CERT.br](https://www.cert.br/) e CAIS/RNP | Alertas e estatísticas do Brasil |
| Relatórios de fornecedores | Análises de campanhas e grupos (Talos, Mandiant, Unit 42, Microsoft, ESET, Kaspersky...) |
| [MISP](/posts/misp-e-relatorio-de-inteligencia/) | Plataforma para guardar, correlacionar e compartilhar tudo isso |

> Ao consultar fontes externas, **pesquise, não envie**. Enviar um arquivo interno para o VirusTotal torna esse
> arquivo disponível para assinantes do serviço. Consulte pelo hash. O mesmo vale para URLs com tokens ou dados
> de clientes.
{: .prompt-danger }

## Como o CTI entra no trabalho do SOC

- **Enriquecimento:** o SIEM ou o SOAR consulta a reputação de IPs e domínios do alerta automaticamente.
- **Detecção:** IOCs de alta confiança viram listas de bloqueio ou alerta; TTPs viram regras Sigma.
- **Hunting:** um relatório novo vira hipótese ("o grupo X usa `rclone` para exfiltrar: aconteceu aqui?").
- **Priorização:** o catálogo KEV e os grupos que atacam o setor definem o que corrigir primeiro.
- **Resposta:** durante um incidente, a CTI diz o que o adversário costuma fazer depois.

## Teste seu conhecimento

1. Por que um feed com milhares de IPs não é, sozinho, inteligência?
2. Qual tipo de CTI melhora mais a detecção do SOC a longo prazo e por quê?
3. Você recebeu um relatório marcado `TLP:AMBER+STRICT`. Pode enviá-lo a um fornecedor que presta serviço para
   sua empresa?

<details markdown="1">
<summary>Respostas</summary>

1. Porque não tem contexto nem responde a uma necessidade. Só vira inteligência quando é analisado e ligado a uma
   decisão: o que bloquear, o que priorizar, o que detectar.
2. A tática (TTPs), porque vira detecção de comportamento, que continua funcionando mesmo quando o adversário troca
   IPs, domínios e hashes.
3. Não. `AMBER+STRICT` limita a informação à sua organização. Com `TLP:AMBER`, seria possível compartilhar com
   quem precisa saber para proteger a organização.

</details>

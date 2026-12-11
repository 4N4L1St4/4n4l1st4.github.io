---
title: "NOC: o que faz e as ferramentas Zabbix, Grafana, phpIPAM e GLPI"
icone: chart-line
date: 2026-12-10 09:10:00 -0300
categories: [Fundamentos, Operações]
tags: [fundamentos, noc, monitoramento, zabbix, grafana, glpi]
description: "O papel do Centro de Operações de Rede, como ele se diferencia do SOC e as ferramentas open source mais usadas."
image:
  path: /assets/img/posts/noc-e-ferramentas.webp
  alt: "Capa: NOC: o que faz e as ferramentas Zabbix, Grafana, phpIPAM e GLPI"
---

O **NOC** (*Network Operations Center*) cuida para que a infraestrutura **funcione**. O **SOC**
(*Security Operations Center*) cuida para que ela **não seja comprometida**. São times diferentes, mas que
olham muitas vezes para os mesmos sinais.

## NOC x SOC

| | NOC | SOC |
|---|---|---|
| Pergunta principal | Está funcionando e com bom desempenho? | Está sendo atacado ou foi comprometido? |
| Foco | Disponibilidade e performance | Confidencialidade, integridade e disponibilidade |
| Sinais típicos | Link caído, CPU alta, disco cheio, latência | Login suspeito, malware, exfiltração |
| Ferramentas | Zabbix, Grafana, PRTG, phpIPAM | SIEM, EDR, IDS, SOAR |
| Métricas | Uptime, SLA, MTTR | MTTD (tempo para detectar), MTTR |

Um pico de tráfego às 3h da manhã aparece primeiro no gráfico do NOC, e pode ser exfiltração de dados.
Um servidor que reinicia sozinho pode ser falha de hardware ou um ransomware. Por isso a **comunicação entre
NOC e SOC** é parte do processo de resposta a incidentes.

## Funções do NOC

- **Monitoramento 24×7** de links, servidores, serviços e aplicações.
- **Detecção e triagem** de falhas, com abertura de chamado e escalonamento.
- **Gestão de mudanças**: janelas de manutenção, atualizações e patches.
- **Gestão de capacidade**: prever quando disco, link ou CPU vão faltar.
- **Documentação**: inventário, topologia, procedimentos (*runbooks*).

## Ferramentas

### Zabbix: monitoramento

Plataforma open source que coleta métricas e dispara alertas.

- Coleta por **agente** instalado no host ou sem agente por **SNMP**, IPMI, JMX, HTTP e ICMP.
- **Triggers** definem quando algo é problema: `CPU > 90% por 5 minutos`.
- Alertas por e-mail, Telegram, Teams e webhooks.
- **Templates** prontos para Linux, Windows, switches, bancos de dados.

Uso em segurança: alertar quando um **serviço de segurança para** (agente do antivírus, do SIEM, do backup).
Atacantes costumam desligá-los antes de agir.

### Grafana: visualização

Plataforma de **dashboards**. Não coleta nada sozinha: lê de fontes como Prometheus, InfluxDB,
Elasticsearch, Loki e o próprio Zabbix.

- Painéis de rede, servidores e aplicações em uma única tela (a "parede" do NOC).
- Alertas baseados nas consultas.
- Útil também para o SOC: gráficos de volume de alertas, logins falhos e tráfego por país.

### phpIPAM: gestão de endereços IP

Sistema web para **inventariar sub-redes, VLANs e IPs** (*IP Address Management*).

- Evita conflito de IP e "planilha de IPs desatualizada".
- Registra quem é o dono de cada sub-rede e o que roda em cada IP.
- Tem API para integrar com outras ferramentas.

Uso em segurança: quando um alerta mostra `10.20.30.45`, o analista descobre em segundos de que sub-rede,
área e responsável é aquele IP.

### GLPI: gestão de serviços e ativos (ITSM)

Sistema de **chamados** e **inventário** de TI.

- Abertura e acompanhamento de chamados, com SLA.
- Inventário automático de hardware e software (com agente).
- Base de conhecimento, contratos e fornecedores.

Uso em segurança: o inventário de software mostra **quais máquinas têm uma versão vulnerável** quando sai
uma CVE nova.

## Resumo

| Ferramenta | Função | Valor para segurança |
|---|---|---|
| Zabbix | Coletar métricas e alertar | Detectar serviços de proteção parados, picos anormais |
| Grafana | Visualizar | Dashboards de NOC e SOC |
| phpIPAM | Inventário de IPs | Contexto rápido de um IP em um alerta |
| GLPI | Chamados e inventário | Saber onde está o software vulnerável |

> **Você só protege o que conhece.** Inventário de ativos e de rede é o **controle número 1** do CIS Controls,
> e quem costuma mantê-lo é o NOC.
{: .prompt-tip }

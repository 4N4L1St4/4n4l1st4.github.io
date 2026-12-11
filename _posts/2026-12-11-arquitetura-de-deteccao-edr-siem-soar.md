---
title: "Arquitetura de detecção: EDR, SIEM e SOAR integrados e o ciclo de vida das regras"
icone: layer-group
date: 2026-12-10 22:20:00 -0300
categories: [Blue Team, N3]
tags: [blue team, engenharia de detecção, siem, edr, soar, pipeline de dados, risk-based alerting]
description: "Como desenhar o fluxo do dado ao caso: coleta, pipeline e normalização, onde cada ferramenta detecta, alertas baseados em risco, ciclo de vida das regras com métricas de qualidade, e o controle de custo do SIEM."
image:
  path: /assets/img/posts/arquitetura-de-deteccao-edr-siem-soar.webp
  alt: "Capa: Arquitetura de detecção: EDR, SIEM e SOAR integrados e o ciclo de vida das regras"
---

Cada ferramenta do SOC é boa em uma parte: o EDR vê o endpoint em detalhe e reage rápido; o SIEM junta fontes e
correlaciona; o SOAR automatiza e organiza o caso. O N3 é responsável por fazer esse conjunto funcionar como **um
sistema de detecção**, com dados confiáveis, regras de qualidade medida e custo sob controle.

## O fluxo do dado ao caso

```text
Fontes ─▶ Coleta ─▶ Pipeline ─▶ Armazenamento ─▶ Detecção ─▶ Orquestração ─▶ Caso
(EDR,     (agentes,  (filtrar,    (SIEM quente,     (regras,    (SOAR:          (TheHive,
 AD,       syslog,    normalizar,  data lake frio)   correlação, enriquecer,     ITSM)
 firewall, APIs)      enriquecer)                    risco)      agir)
 nuvem)
```

### Pipeline e normalização

Entre a fonte e o SIEM, uma camada de pipeline (Logstash, Vector, Cribl, Fluent Bit, ou o próprio coletor do
SIEM) faz o trabalho que mais influencia a qualidade da detecção:

- **filtrar** o que não serve para segurança (logs de depuração, eventos repetidos sem valor);
- **normalizar** os campos para um esquema comum, como **ECS** (Elastic), **OCSF** (aberto, adotado por vários
  fornecedores) ou **ASIM** (Sentinel). Com isso, uma regra sobre "login com falha" funciona para AD, VPN e nuvem;
- **enriquecer** com contexto: dono do ativo, criticidade, se o IP é interno, geolocalização;
- **rotear:** dados de alto valor para o SIEM (caro e rápido), o resto para armazenamento barato (data lake),
  consultável quando preciso.

## Onde cada ferramenta detecta

| Tipo de detecção | Melhor lugar | Por quê |
|---|---|---|
| Comportamento em um único endpoint (injeção, acesso ao LSASS, ransomware) | **EDR** | Telemetria rica e resposta em segundos |
| Correlação entre fontes (VPN + AD + endpoint) | **SIEM** | Só ele vê tudo junto |
| Identidade e nuvem | **SIEM** ou XDR do provedor | Logs vêm de APIs da nuvem |
| Padrões de longo prazo (beaconing de dias, contas que mudam de comportamento) | **SIEM / data lake** com regras agendadas | Precisa de histórico |
| Resposta repetitiva | **SOAR** | Consistência e velocidade |

Evite duplicar: se o EDR já alerta "dump do LSASS", o SIEM não precisa de outra regra igual, e sim de uma regra que
**use** esse alerta em correlação (por exemplo, alerta do EDR + logon da mesma conta em outro servidor em seguida).

## Alertas baseados em risco

Muitas regras boas são **fracas sozinhas**: um `whoami`, um `net group "domain admins"`, um PowerShell codificado.
Cada uma, isolada, gera falso positivo; juntas, no mesmo host em uma hora, contam uma história. O **risk-based
alerting** (RBA) faz exatamente isso:

1. Regras de baixa fidelidade **não abrem alerta**; elas somam pontos de risco a uma entidade (host ou usuário),
   com a técnica ATT&CK associada.
2. Uma regra de correlação abre o alerta quando a entidade passa de um limite de pontos **ou** acumula técnicas de
   várias táticas diferentes em uma janela.

```text
index=risco earliest=-24h
| stats sum(risk_score) AS pontos dc(mitre_tactic) AS taticas values(regra) AS regras BY risk_object
| where pontos >= 100 OR taticas >= 3
```

O resultado: muito menos alertas, cada um com o contexto completo da cadeia.

## O ciclo de vida de uma regra

| Fase | O que acontece |
|---|---|
| **Ideia** | Vem de CTI, caçada, incidente, exercício de Purple Team ou lacuna no ATT&CK |
| **Desenvolvimento** | Regra em Sigma no repositório (aula de [huntbook](/posts/huntbook-repositorio-de-hunting/)), com documentação |
| **Teste** | Positivo gerado em laboratório (Atomic Red Team) e negativo: histórico de 30 dias para medir volume |
| **Implantação** | Revisão por pares, publicação no SIEM, playbook associado |
| **Ajuste** | Exceções documentadas, revisão do volume nas primeiras semanas |
| **Revisão periódica** | A regra ainda dispara no teste? A fonte de dados ainda chega? |
| **Aposentadoria** | Regras que nunca geram verdadeiro positivo e cuja técnica é coberta de outra forma |

### Métricas de qualidade por regra

- **Volume** de alertas por semana.
- **Precisão:** verdadeiros positivos ÷ total de alertas (marcados na triagem).
- **Tempo médio de triagem** do alerta.
- **Último teste bem-sucedido** (a regra ainda funciona?).
- **Cobertura:** técnicas ATT&CK cobertas por pelo menos uma regra testada.

Regras com precisão muito baixa e volume alto são candidatas a virar regras de risco (RBA) em vez de alertas.

> A métrica mais esquecida é o **último teste**. Mudanças em agentes, parsers ou campos quebram regras em silêncio:
> elas param de disparar e ninguém percebe. Testes automáticos periódicos (aula de
> [validação contínua](/posts/validacao-continua-de-controles/)) resolvem isso.
{: .prompt-warning }

## Custo do SIEM

SIEM costuma ser cobrado por volume ingerido. Para controlar sem perder visibilidade:

- meça o volume por fonte e por tipo de evento, e compare com o uso em regras e investigações;
- filtre ruído no pipeline (por exemplo, eventos 5156 da plataforma de filtragem do Windows costumam ser enormes e
  pouco usados);
- mande fontes volumosas e pouco consultadas para o data lake;
- reveja a configuração do Sysmon para o equilíbrio certo (aula de [Sysmon](/posts/sysmon/)).

## Teste seu conhecimento

1. Por que normalizar os campos para um esquema comum melhora a detecção?
2. Como o risk-based alerting reduz o volume de alertas sem perder detecção?
3. Por que uma regra pode parar de funcionar sem ninguém perceber, e como evitar?

<details markdown="1">
<summary>Respostas</summary>

1. Porque uma mesma regra passa a funcionar para várias fontes (AD, VPN, nuvem), consultas ficam consistentes e a
   correlação entre fontes fica possível.
2. Regras fracas deixam de abrir alertas e somam risco a hosts e usuários. Só a combinação de vários sinais, ou de
   várias táticas, abre o alerta, já com o contexto completo.
3. Mudanças em agentes, parsers, nomes de campo ou na coleta fazem a regra deixar de casar. A solução é testar
   periodicamente, de forma automática, se cada regra ainda dispara com um evento de teste.

</details>

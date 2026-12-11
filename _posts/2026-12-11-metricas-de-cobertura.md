---
title: "Métricas de Purple Team: cobertura de detecção, tempo até o alerta e redução de risco"
icone: chart-line
date: 2026-12-11 10:40:00 -0300
categories: [Purple Team, N3]
tags: [purple team, métricas, cobertura, att&ck, gestão de vulnerabilidades, programa]
description: "Como medir um programa de Purple Team sem cair na armadilha do mapa verde do ATT&CK: cobertura ponderada pelas técnicas relevantes, qualidade da detecção, tempo até o alerta, ciclo de vulnerabilidades e como apresentar a evolução."
image:
  path: /assets/img/posts/metricas-de-cobertura.webp
  alt: "Capa: Métricas de Purple Team: cobertura de detecção, tempo até o alerta e redução de risco"
---

"Cobrimos 70% do ATT&CK" é uma frase que impressiona e quase não diz nada. Que técnicas? Detectadas como? Testadas
quando? Um programa de Purple Team precisa de métricas que mostrem **redução de risco real** e que orientem o que
fazer a seguir.

## A armadilha do mapa verde

O ATT&CK tem centenas de técnicas e subtécnicas, e cada uma pode ser executada de muitas formas. Pintar uma técnica
de verde porque **uma** regra cobre **uma** variação cria falsa segurança. Problemas comuns:

- contar regras que **nunca foram testadas**;
- tratar todas as técnicas como igualmente importantes;
- ignorar a qualidade: uma regra com 99% de falsos positivos não é cobertura, é ruído;
- não considerar a data do último teste.

## Métricas de cobertura que funcionam

### Cobertura ponderada

Parta das técnicas **relevantes** (perfil de ameaça, aula de
[emulação de adversários](/posts/emulacao-de-adversarios-caldera/)) e dê peso a cada uma:

```text
cobertura ponderada = Σ (peso da técnica × nota da detecção) ÷ Σ (peso da técnica)

nota da detecção:  1,0 = alerta testado nos últimos 90 dias
                   0,5 = registrado (dá para caçar) ou alerta sem teste recente
                   0,0 = nada
peso:              3 = usada por vários adversários relevantes; 2 = por algum; 1 = genérica
```

Exemplo simplificado:

| Técnica | Peso | Resultado do último teste | Nota | Peso × nota |
|---|---|---|---|---|
| T1059.001 PowerShell | 3 | Alerta (out/2026) | 1,0 | 3,0 |
| T1003.001 LSASS | 3 | Alerta (nov/2026) | 1,0 | 3,0 |
| T1021.002 SMB lateral | 3 | Registrado | 0,5 | 1,5 |
| T1486 Cifragem para impacto | 3 | Nada | 0 | 0 |
| T1053.005 Tarefa agendada | 2 | Alerta (dez/2026) | 1,0 | 2,0 |
| **Total** | **14** | | | **9,5 → 68%** |

O número é menos importante que a lista: ela mostra exatamente onde investir (aqui, cifragem para impacto e SMB
lateral).

### Qualidade da detecção

- **Precisão** das regras que cobrem técnicas prioritárias (verdadeiros positivos ÷ alertas).
- **Contexto do alerta:** o analista consegue triar só com o que está no alerta? (Avaliado nos exercícios.)
- **Profundidade:** quantas variações da técnica a regra pega (teste com mais de um procedimento).

### Tempo

- **Tempo até o alerta** nos exercícios (da execução ao alerta na fila).
- **Tempo até a contenção** quando o SOC participa sem saber (exercícios com controle branco).
- **Fase do primeiro alerta** na emulação de cadeia completa: quanto mais cedo, melhor.

### Ciclo de vulnerabilidades

- Vulnerabilidades do KEV com **exposição validada** em até X dias da inclusão.
- Correções **confirmadas por reteste** ÷ correções declaradas.
- Vulnerabilidades críticas com **detecção da exploração** ativa enquanto não corrigidas.

### Saúde do programa

- Ações dos relatórios concluídas e validadas no prazo.
- Regras com teste automático e último teste bem-sucedido (aula de
  [validação contínua](/posts/validacao-continua-de-controles/)).
- Exercícios realizados × planejados.

## Apresentando para a gestão

Use poucos números e uma história de evolução:

```text
Purple Team - 2º semestre de 2026
• Cobertura ponderada das técnicas de ransomware: 41% → 68%
• Tempo médio até o alerta nos exercícios: 22 min → 6 min
• Vulnerabilidades do KEV validadas em até 72 h: 55% → 90%
• 3 lacunas críticas abertas (cifragem para impacto, SMB lateral, exfiltração para nuvem)
  → pedido: licença de módulo de proteção contra ransomware no EDR (decisão até fevereiro)
```

Sempre feche com **o que falta e o que é preciso decidir**. Métrica que só mostra o lado bom vira propaganda.

## Teste seu conhecimento

1. Por que "70% do ATT&CK coberto" é uma métrica fraca?
2. O que a cobertura ponderada faz de diferente?
3. Por que medir correções confirmadas por reteste, e não só correções declaradas?

<details markdown="1">
<summary>Respostas</summary>

1. Porque pode incluir regras nunca testadas, trata todas as técnicas como iguais, ignora a qualidade dos alertas e
   considera uma única variação como cobertura total.
2. Considera apenas as técnicas relevantes para a empresa, dá peso a elas pela importância e dá nota à detecção
   conforme o resultado de testes recentes.
3. Porque uma correção declarada pode estar incompleta ou não ter sido aplicada em todos os sistemas. O reteste é a
   evidência de que o risco foi realmente reduzido.

</details>

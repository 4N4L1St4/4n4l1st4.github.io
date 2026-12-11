---
title: "Validação contínua de controles: BAS, testes agendados e alertas de regra quebrada"
icone: heart-pulse
date: 2026-12-11 10:30:00 -0300
categories: [Purple Team, N3]
tags: [purple team, bas, validação contínua, detection engineering, monitoramento, controles]
description: "Como sair do exercício pontual para a validação contínua: plataformas de Breach and Attack Simulation, testes agendados em produção com segurança, monitoramento da saúde da coleta e o tratamento de regressões."
image:
  path: /assets/img/posts/validacao-continua-de-controles.webp
  alt: "Capa: Validação contínua de controles: BAS, testes agendados e alertas de regra quebrada"
---

Um exercício de Purple Team mostra o estado da defesa **naquele dia**. Na semana seguinte, um agente do EDR é
atualizado, um parser do SIEM muda, uma GPO é sobrescrita, e uma regra que funcionava para de disparar sem que
ninguém perceba. A **validação contínua** responde à pergunta "a defesa ainda funciona hoje?" todos os dias.

## Por que controles se degradam

| Causa | Exemplo |
|---|---|
| Mudança na coleta | Agente atualizado deixa de enviar um canal de log |
| Mudança no parser | Campo renomeado (`process.command_line` → `process.args`) quebra a regra |
| Mudança de configuração | GPO de auditoria sobrescrita, exceção ampla adicionada ao EDR |
| Mudança no ambiente | Novas máquinas sem agente, novo segmento sem coleta |
| Mudança na regra | Ajuste para reduzir falsos positivos que, sem querer, removeu os verdadeiros |

## As três camadas

### 1. Saúde da coleta (a base)

Antes de testar regras, garanta que os dados chegam:

- alerta quando uma **fonte para de enviar** (por host e por tipo de log) além do esperado;
- comparação diária entre o **inventário** e os hosts que enviaram logs (cobertura de telemetria);
- monitoramento de **volume** por fonte: quedas bruscas indicam problema.

```text
# Lógica de regra no SIEM: host que parou de enviar eventos de segurança
para cada host em inventário_critico:
  se último_evento(host, canal="Security") > 60 minutos: alertar "coleta interrompida"
```

### 2. Testes agendados de detecção

Execute periodicamente, de forma automática, os testes ligados às regras (aula de
[automação de testes](/posts/automacao-de-testes-purple/)):

- **no laboratório**, todos os testes, toda noite;
- **em produção**, só testes **seguros**, em máquinas **canário** dedicadas (uma estação e um servidor de cada tipo
  importante), com contas de teste, marcados para o SOC reconhecer;
- **eventos sintéticos**: para regras que não podem ser exercitadas de verdade em produção (DCSync, dump do LSASS),
  injete periodicamente um evento de teste identificado no pipeline do SIEM e confira o alerta.

Os alertas gerados pelos testes devem ser **marcados e fechados automaticamente** (por exemplo, pelo SOAR,
reconhecendo o host canário e a conta de teste), para não poluir a fila do SOC, mas **contados** como prova de que a
regra funciona.

### 3. Plataformas de BAS

As plataformas de **Breach and Attack Simulation** (BAS) fazem a validação contínua como produto: agentes em
máquinas da empresa executam milhares de simulações seguras (e-mail, web, endpoint, movimento lateral, exfiltração
simulada) e se integram ao SIEM e ao EDR para verificar se cada uma foi prevenida ou detectada.

| Prós | Contras |
|---|---|
| Biblioteca grande e atualizada com ameaças recentes | Custo |
| Agendamento e relatórios prontos | Simulações genéricas, nem sempre iguais ao seu ambiente |
| Integração com controles (EDR, SIEM, gateways) | Risco de confiar no "painel verde" sem entender o teste |

Alternativas abertas cobrem boa parte: Atomic Red Team + Caldera + scripts de validação + um painel próprio.

## Tratando regressões

Quando um teste agendado falha:

1. **Alerta para a engenharia de detecção** (não para a fila do SOC), com a regra, o teste e a última execução
   bem-sucedida.
2. **Diagnóstico** pela cadeia: o log foi gerado? coletado? parseado? a regra rodou? o alerta foi suprimido?
3. **Correção** e reteste.
4. **Registro** da causa: se a mesma causa se repete (por exemplo, atualizações de parser), crie uma verificação
   específica para ela.

## Indicadores

- Porcentagem de regras com **teste automático** associado.
- Porcentagem de regras cujo último teste foi **bem-sucedido** nos últimos 7 dias.
- Tempo médio entre a regressão e sua correção.
- Cobertura de telemetria: hosts do inventário enviando logs ÷ total.

## Teste seu conhecimento

1. Cite três causas comuns de uma regra parar de funcionar sem ninguém alterar a regra.
2. Por que usar máquinas canário em produção?
3. Para onde deve ir o alerta de um teste agendado que falhou, e por quê?

<details markdown="1">
<summary>Respostas</summary>

1. Por exemplo: atualização do agente que deixa de enviar logs, mudança de parser ou nome de campo, GPO de
   auditoria sobrescrita, exceção ampla adicionada no EDR.
2. Para executar testes seguros em ambiente real, com a configuração de produção, sem risco para sistemas de
   negócio, e de forma que o SOC reconheça facilmente os alertas de teste.
3. Para a engenharia de detecção, porque é um problema de manutenção da defesa, não um incidente. Mandar para a
   fila do SOC só geraria ruído.

</details>

---
title: "Relatório de Purple Team: resultados por técnica, lacunas, ações e evolução"
icone: file-lines
date: 2026-12-11 10:00:00 -0300
categories: [Purple Team, N2]
tags: [purple team, relatório, att&ck navigator, métricas, lições aprendidas]
description: "Como registrar e apresentar um exercício de Purple Team: tabela de resultados por técnica, camada do ATT&CK Navigator, lacunas com causa e dono, ações com prazo, resumo executivo e comparação entre ciclos."
image:
  path: /assets/img/posts/relatorio-purple-team.webp
  alt: "Capa: Relatório de Purple Team: resultados por técnica, lacunas, ações e evolução"
---

Um exercício de Purple Team só gera valor se o resultado virar **ação com dono e prazo**, e se o próximo ciclo
mostrar que as coisas melhoraram. O relatório é diferente do relatório de pentest: em vez de uma lista de
vulnerabilidades, ele mostra **o que a defesa viu, o que deixou passar e o que foi melhorado durante o próprio
exercício**.

## Estrutura

1. **Resumo executivo** (uma página).
2. **Escopo e cenário:** ameaça emulada, técnicas escolhidas e por quê, ambiente, datas, participantes.
3. **Resultados por técnica**.
4. **Mapa de cobertura** (ATT&CK Navigator).
5. **Lacunas e causas**.
6. **Melhorias feitas durante o exercício**.
7. **Plano de ação**.
8. **Comparação com o ciclo anterior**.
9. Anexos: comandos executados com horário, consultas, regras novas.

## Resultados por técnica

A tabela central. Uma linha por teste, com evidência:

| # | Técnica | Teste | Horário | Prevenção | Detecção | Tempo até o alerta | Observação |
|---|---|---|---|---|---|---|---|
| 1 | T1566.001 Anexo de phishing | ZIP com EICAR | 10:02 | Bloqueado no gateway | Alerta | 1 min | OK |
| 2 | T1204.002 Execução pelo usuário | Documento com macro inofensiva | 10:10 | Não bloqueado | Alerta | 3 min | Macro executou: GPO de bloqueio não aplicada no grupo financeiro |
| 3 | T1053.005 Tarefa agendada | Atomic | 10:25 | Não | Registrado | — | Sem regra; criada durante o exercício, reteste alertou |
| 4 | T1003.001 LSASS | Atomic | 10:40 | Bloqueado pelo EDR | Alerta no EDR | Imediato | Alerta **não** chegou ao SIEM: integração quebrada |
| 5 | T1021.002 SMB lateral | Serviço remoto | 10:55 | Não | Nada | — | Auditoria 5140 desligada nos servidores |

Classificações claras evitam discussões: prevenção (bloqueado ou não) e detecção (alerta, registrado, nada) são
colunas separadas, porque uma técnica pode ser bloqueada sem gerar alerta, e isso também é um problema.

## Mapa de cobertura

Exporte uma camada do **ATT&CK Navigator** com uma cor por resultado (por exemplo, verde para alertado, amarelo
para registrado, vermelho para nada, azul para bloqueado). Ela mostra de relance onde estão as lacunas e, comparada
com o ciclo anterior, a evolução.

## Lacunas: sempre com a causa

"A técnica não foi detectada" não ajuda. Diga **por quê**, porque cada causa tem um dono diferente:

| Causa | Dono típico |
|---|---|
| Log não gerado (auditoria desligada) | Infraestrutura / GPO |
| Log gerado mas não coletado | Equipe do SIEM |
| Log coletado mas sem regra | Engenharia de detecção |
| Regra existe mas não disparou (campo errado, exceção ampla) | Engenharia de detecção |
| Alerta gerado mas não chegou ao analista (integração, prioridade) | Equipe do SIEM / SOAR |
| Controle preventivo ausente ou mal aplicado | Infraestrutura / segurança |

## Plano de ação

| # | Ação | Dono | Prazo | Como validar |
|---|---|---|---|---|
| 1 | Aplicar a GPO de bloqueio de macros ao grupo financeiro | Infraestrutura | 15 dias | Repetir teste 2 |
| 2 | Corrigir integração EDR → SIEM | Equipe do SIEM | 7 dias | Repetir teste 4 e conferir alerta no SIEM |
| 3 | Ativar auditoria de compartilhamento nos servidores | Infraestrutura | 30 dias | Repetir teste 5 |
| 4 | Regra para SMB lateral (logon tipo 3 + serviço criado) | Engenharia de detecção | 30 dias | Repetir teste 5 |

A coluna **"Como validar"** é o que fecha o ciclo: toda ação termina em reteste.

## Resumo executivo

Para a gestão, uma página com:

- **objetivo** em uma frase ("verificar se detectamos as técnicas usadas por grupos de ransomware que atacam o
  setor");
- **resultado** em números: de 20 técnicas testadas, 9 alertadas, 4 bloqueadas, 5 só registradas, 2 sem rastro;
- **evolução**: no ciclo anterior eram 5 alertadas;
- **os três principais riscos** encontrados, em linguagem de negócio;
- **o que foi corrigido durante o exercício** e o que precisa de decisão ou investimento.

## Comparando ciclos

Indicadores que mostram evolução ao longo dos exercícios:

- porcentagem de técnicas testadas com alerta (cobertura de detecção);
- porcentagem bloqueada (cobertura de prevenção);
- tempo médio até o alerta;
- ações do ciclo anterior concluídas e **validadas por reteste**.

## Teste seu conhecimento

1. Por que separar as colunas de prevenção e detecção?
2. Por que toda lacuna precisa da causa?
3. O que torna uma ação do plano realmente "concluída"?

<details markdown="1">
<summary>Respostas</summary>

1. Porque são resultados independentes: uma técnica pode ser bloqueada sem gerar alerta (o SOC não sabe que houve
   tentativa) ou detectada sem ser bloqueada.
2. Porque cada causa (log não gerado, não coletado, sem regra, regra quebrada, integração) tem um dono e uma
   correção diferentes.
3. O reteste: repetir o teste correspondente e obter o resultado esperado.

</details>

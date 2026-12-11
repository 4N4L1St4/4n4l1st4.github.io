---
title: "Exercício de Purple Team completo: da CTI ao reteste, passo a passo"
icone: flag-checkered
date: 2026-12-11 10:50:00 -0300
categories: [Purple Team, N3]
tags: [purple team, exercício, projeto final, emulação, gestão de vulnerabilidades, relatório]
description: "O projeto final da trilha: planejar e conduzir um exercício de Purple Team inteiro, com cenário baseado em CTI, uma CVE do KEV reproduzida em laboratório, cadeia de técnicas emulada, melhorias em tempo real, relatório e reteste."
image:
  path: /assets/img/posts/exercicio-purple-completo.webp
  alt: "Capa: Exercício de Purple Team completo: da CTI ao reteste, passo a passo"
---

Este é o projeto final da trilha. Ele junta tudo do Purple Team, e boa parte do Blue Team, em um exercício
completo que você pode executar no seu laboratório e usar como peça de portfólio. O resultado esperado não é "o
ataque funcionou", e sim **uma defesa mensuravelmente melhor e documentada**.

## Cenário

A CTI publicou um alerta: um grupo de extorsão está explorando uma vulnerabilidade de um appliance de borda (uma
CVE recente do **KEV**) e, depois de entrar, usa as mesmas técnicas de sempre: descoberta, roubo de credenciais,
movimento lateral por SMB, persistência com tarefa agendada e, por fim, cifragem.

Escolha para o seu laboratório uma CVE com ambiente disponível no Vulhub que permita execução remota em uma
aplicação web, para representar o acesso inicial.

## Fase 1: planejamento (2 h)

| Entrega | Conteúdo |
|---|---|
| Regras de engajamento | Escopo (o laboratório), técnicas permitidas, critérios de parada (aula de [escopo](/posts/escopo-e-regras-de-engajamento/)) |
| Plano de teste | 10 a 15 passos com técnica ATT&CK, procedimento, resultado esperado e regra que deveria disparar |
| Linha de base | Camada do Navigator com a cobertura **esperada** antes do teste |

Exemplo de plano:

| # | Fase | Técnica | Procedimento | Regra esperada |
|---|---|---|---|---|
| 1 | Acesso inicial | T1190 | PoC da CVE no servidor web do laboratório, executando `id` | Servidor web gerando shell |
| 2 | Execução | T1059.004 | Shell interativo no servidor web | Idem |
| 3 | Descoberta | T1087.002, T1482 | Atomic | RBA de descoberta |
| 4 | Credenciais | T1003.001 | Atomic (laboratório) | [LSASS](/deteccao/win-acesso-memoria-lsass/) |
| 5 | Credenciais | T1558.003 | Pedido de tíquete para a conta isca | [Kerberoasting](/deteccao/ad-kerberoasting/) |
| 6 | Lateral | T1021.002 | Serviço remoto em `SRV01` | Logon tipo 3 + serviço |
| 7 | Persistência | T1053.005 | Atomic | [Tarefa agendada](/deteccao/win-tarefa-agendada-criada/) |
| 8 | Impacto (simulado) | T1486 | Script que renomeia **arquivos de teste** em uma pasta isca | Renomeação em massa |
| 9 | Defesa | T1685.005 | Limpar log de segurança no laboratório | [Log de auditoria limpo](/deteccao/win-log-de-auditoria-limpo/) |

## Fase 2: a vulnerabilidade (2 h)

Siga as aulas de [reproduzir PoC](/posts/reproduzir-poc-em-laboratorio/) e
[validar exposição](/posts/validar-exposicao-sem-dano/):

1. Leia o aviso, escolha e **revise** o PoC.
2. Reproduza contra a versão vulnerável com captura de rede e logs.
3. Escreva a verificação não destrutiva (template do nuclei, se não houver um) e rode contra o laboratório.
4. Escreva a detecção da exploração e da pós-exploração.
5. Aplique a correção e **reteste** com o PoC e com a verificação.

## Fase 3: execução da cadeia (3 h)

1. Restaure os snapshots e confirme a telemetria.
2. Execute o plano passo a passo, anotando horários (ou crie um adversário no
   [Caldera](/posts/emulacao-de-adversarios-caldera/) com as habilidades correspondentes).
3. A cada passo, pause e registre: prevenção (sim ou não), detecção (alerta, registrado, nada), tempo até o alerta.
4. Quando algo não for detectado, **descubra a causa** na hora (log não gerado, não coletado, sem regra, regra
   quebrada).
5. Se a correção for rápida (uma regra nova, um ajuste de auditoria), faça, **repita o passo** e registre como
   "melhorado durante o exercício".

## Fase 4: análise e relatório (2 h)

Use o modelo da aula de [relatório de Purple Team](/posts/relatorio-purple-team/):

- tabela de resultados por técnica, com causa das lacunas;
- camadas do Navigator **antes** (esperado) e **depois** (real e com as melhorias);
- análise da cadeia: em que fase o primeiro alerta apareceria? haveria tempo de conter antes do impacto?
- registro da CVE para a gestão de vulnerabilidades;
- plano de ação com dono, prazo e "como validar";
- resumo executivo de uma página.

## Fase 5: reteste (1 h, uma semana depois)

Repita os passos que falharam depois das correções planejadas e atualize a camada do Navigator. Esse é o momento
mais importante do exercício: **mostrar que a lacuna fechou**.

## Critérios de avaliação

- O plano foi baseado em inteligência e respeitou as regras de engajamento?
- O PoC foi revisado antes de executar, e a verificação não destrutiva funciona?
- Cada lacuna tem causa e ação?
- Houve melhorias durante o exercício, comprovadas por repetição?
- O reteste confirmou as correções?
- O relatório permite que outra pessoa repita o exercício?

## Para o portfólio

Publique o plano, as regras criadas (com testes), o template de verificação e o relatório, **sempre com dados de
laboratório**. É uma demonstração completa do que um analista de Purple Team faz: entender a ameaça, reproduzir o
que já é conhecido com segurança e transformar isso em defesa melhor e comprovada.

## Teste seu conhecimento

1. Por que a fase de reteste é a mais importante do exercício?
2. O que fazer quando um passo não é detectado durante a execução?
3. Por que simular a fase de impacto com arquivos de teste em uma pasta isca?

<details markdown="1">
<summary>Respostas</summary>

1. Porque é ela que comprova que as lacunas encontradas foram realmente fechadas. Sem reteste, o exercício termina
   em uma lista de intenções.
2. Descobrir a causa na hora (geração, coleta, regra, integração), corrigir se for rápido, repetir o passo e
   registrar a melhoria; se não for rápido, registrar a lacuna com causa e ação.
3. Para exercitar a detecção de impacto (renomeação ou modificação em massa) sem nenhum risco de perder dados reais
   e de forma reversível.

</details>

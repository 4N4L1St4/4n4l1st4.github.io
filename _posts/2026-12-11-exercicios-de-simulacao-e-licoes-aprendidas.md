---
title: "Exercícios de simulação (tabletop) e lições aprendidas"
icone: people-group
date: 2026-12-10 15:40:00 -0300
categories: [Blue Team, N1]
tags: [blue team, tabletop, simulado, lições aprendidas, ransomware, phishing]
description: "Como planejar e conduzir um exercício de mesa de ransomware ou phishing, medir a resposta e escrever um relatório de lições aprendidas que gere melhorias reais."
image:
  path: /assets/img/posts/exercicios-de-simulacao-e-licoes-aprendidas.webp
  alt: "Capa: Exercícios de simulação (tabletop) e lições aprendidas"
---

O pior momento para descobrir que ninguém sabe quem autoriza desligar um servidor é durante um ransomware.
**Exercícios de simulação** colocam as pessoas diante de um incidente fictício para encontrar essas falhas
antes do incidente real.

## Tipos de exercício

| Tipo | Como é | Custo | Quando usar |
|---|---|---|---|
| **Tabletop (mesa)** | Conversa guiada sobre um cenário, sem tocar nos sistemas | Baixo | Começar; envolver gestão, jurídico, comunicação |
| **Simulação técnica** | O SOC investiga artefatos e alertas gerados em laboratório | Médio | Treinar análise e ferramentas |
| **Phishing simulado** | Campanha controlada para os usuários | Baixo/médio | Medir e treinar conscientização |
| **Purple team** | Red Team executa técnicas e o Blue Team detecta, juntos | Médio/alto | Validar detecções técnica por técnica |
| **Teste de restauração** | Recuperar sistemas reais a partir do backup | Médio | Provar que o backup funciona |

## Montando um tabletop de ransomware

**Objetivos (escolha 2 ou 3):** testar a cadeia de decisão para isolar servidores, verificar se os contatos
estão atualizados, validar o tempo para recuperar o sistema mais crítico.

**Participantes:** SOC, infraestrutura, gestor de TI, jurídico, comunicação, DPO, um representante do negócio.
Um **facilitador** conduz e um **anotador** registra decisões e tempos.

**Roteiro em injeções** (cada uma é uma nova informação entregue ao grupo):

| Tempo | Injeção | Perguntas ao grupo |
|---|---|---|
| T+0 | Segunda, 6h40: o EDR alerta `vssadmin delete shadows` em um servidor de arquivos | Quem recebe? Quem decide isolar? Como acordar essa pessoa? |
| T+20 min | Mais três servidores com arquivos renomeados para `.lock` | Desligar a rede entre zonas? Quem autoriza? Qual o impacto no negócio? |
| T+1 h | Nota de resgate cita 200 GB de dados exfiltrados | Há dados pessoais? Quando avisar a ANPD e os titulares? Quem fala com a imprensa? |
| T+3 h | O backup do último mês está cifrado; o offline tem 10 dias | Qual a perda aceitável? Quanto tempo para restaurar? Por onde começar? |
| T+1 dia | Um jornalista liga pedindo posicionamento | Quem responde? Existe uma nota pronta? |

Regras do jogo: ninguém está sendo avaliado individualmente; respostas "não sei" são valiosas; o facilitador
não resolve, apenas pergunta.

## Phishing simulado com responsabilidade

- Tenha **aprovação formal** da direção e alinhe com RH e jurídico.
- Meça **quem reportou** (o indicador mais importante), não só quem clicou.
- Quem clicou recebe **orientação imediata e curta**, nunca exposição ou punição.
- Repita com frequência e varie os temas. Uma campanha anual mede pouco.

## Métricas para comparar exercícios

- Tempo até a detecção, até a primeira decisão e até a contenção.
- Quantas decisões travaram por falta de dono.
- Contatos que estavam errados ou desatualizados.
- Taxa de reporte (phishing) e tempo até o primeiro reporte.

## Relatório de lições aprendidas

Estrutura curta e direta:

1. **Resumo:** objetivo, data, participantes, cenário em três linhas.
2. **Linha do tempo:** injeções e respostas, com tempos.
3. **O que funcionou:** para manter.
4. **O que falhou ou travou:** fatos, sem culpados.
5. **Plano de ação:**

| # | Ação | Responsável | Prazo | Status |
|---|---|---|---|---|
| 1 | Definir quem autoriza isolar servidores fora do horário | Gestor de TI | 30 dias | Aberto |
| 2 | Atualizar lista de contatos de emergência (fora do e-mail corporativo) | SOC | 15 dias | Aberto |
| 3 | Testar restauração do servidor de arquivos e medir o tempo | Infraestrutura | 60 dias | Aberto |
| 4 | Criar nota padrão para imprensa sobre incidente cibernético | Comunicação | 30 dias | Aberto |

Sem responsável e prazo, a lição não é aprendida, só registrada. Revise o plano no próximo exercício.

## Teste seu conhecimento

1. Por que começar por um tabletop em vez de uma simulação técnica?
2. Qual o indicador mais importante numa campanha de phishing simulado?
3. O que torna uma lição aprendida efetiva?

<details markdown="1">
<summary>Respostas</summary>

1. Porque é barato, não mexe em sistemas e expõe falhas de decisão e comunicação, que costumam ser as mais graves.
2. A taxa (e a velocidade) de **reporte**, porque mostra se os usuários funcionam como sensores.
3. Ter ação concreta, responsável, prazo e acompanhamento até ser concluída.

</details>

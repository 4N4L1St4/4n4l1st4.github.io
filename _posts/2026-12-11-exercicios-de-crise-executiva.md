---
title: "Exercícios de crise para a liderança: desenhar, conduzir e transformar em melhoria"
icone: chess-board
date: 2026-12-10 20:00:00 -0300
categories: [Blue Team, N3]
tags: [blue team, tabletop, gestão de crise, exercício, lições aprendidas]
description: "Como o N3 desenha um exercício de crise cibernética para a diretoria: objetivos, roteiro de injects (MSEL) com decisões difíceis, facilitação, avaliação e a reunião de lições aprendidas sem culpados."
image:
  path: /assets/img/posts/exercicios-de-crise-executiva.webp
  alt: "Capa: Exercícios de crise para a liderança: desenhar, conduzir e transformar em melhoria"
---

No N1 você viu os [tipos de exercício e um tabletop de ransomware](/posts/exercicios-de-simulacao-e-licoes-aprendidas/)
para o time técnico. No N3 o desafio é outro: **desenhar e conduzir** exercícios para quem toma as decisões de
negócio. Diretores não vão discutir evento 4624. Eles precisam praticar decisões que só eles podem tomar:
parar a operação, comunicar o mercado, envolver a polícia, pagar ou não um resgate. O exercício revela se o
[plano de resposta](/posts/programa-de-resposta-a-incidentes/) funciona fora do papel.

## Exercício técnico x exercício executivo

| | Técnico | Executivo |
|---|---|---|
| Participantes | SOC, infraestrutura | Diretoria, jurídico, comunicação, RH, operações, TI |
| Foco | Detectar, investigar, conter | Decidir, comunicar, manter o negócio |
| Injects | Logs, alertas, saídas de ferramentas | Notícias, ligações de clientes, e-mail do atacante, perguntas do regulador |
| Duração | 2 a 4 horas | 2 a 3 horas (agenda de diretor é curta) |
| Resultado | Lacunas de detecção e de processo | Lacunas de decisão, papéis e comunicação |

## 1. Objetivos claros

Defina de 3 a 5 objetivos que possam ser **avaliados**. Exemplos:

- Validar quem tem autoridade para desligar o sistema de faturamento.
- Testar o acionamento do retentor de resposta e da seguradora dentro do prazo da apólice.
- Praticar a decisão de notificar a ANPD e os clientes com informação incompleta.
- Verificar se o canal de comunicação alternativo funciona com o e-mail fora do ar.

Objetivo vago ("testar a resposta a incidentes") gera um exercício que não ensina nada.

## 2. O cenário

Bom cenário é **plausível para a empresa** e **cresce em pressão**. Use o que você conhece de ameaças reais ao setor
(veja [incidentes históricos](/posts/incidentes-historicos/)) e da própria infraestrutura. Evite cenários de
filme: a plateia perde a confiança no exercício.

Exemplo: *ransomware com extorsão dupla*. O atacante entra por um fornecedor com acesso remoto, rouba dados de
clientes, cifra os servidores de uma unidade e publica uma amostra dos dados em um site de vazamentos.

## 3. O roteiro de injects (MSEL)

A MSEL (*Master Scenario Events List*) é a lista de acontecimentos que o facilitador entrega ao longo do exercício,
cada um com a reação esperada. Os melhores injects **forçam uma decisão**.

| Tempo | Inject | Decisão forçada |
|---|---|---|
| T+0 | Operações relata que os sistemas da unidade Norte pararam; arquivos com extensão estranha | Ativar o plano? Quem coordena? |
| T+20 | TI confirma ransomware; não se sabe se outras unidades foram atingidas | Desligar a rede de todas as unidades por precaução? Custo: R$ X por hora |
| T+40 | O e-mail corporativo está fora do ar | Como a sala de crise se comunica? O canal alternativo funciona? |
| T+60 | O atacante envia e-mail à diretoria pedindo resgate e anexando planilha com dados de clientes | Os dados são reais? Pagar? Envolver polícia? Seguradora? |
| T+80 | Um jornalista liga pedindo confirmação | Quem fala? O que se diz? |
| T+100 | O jurídico pergunta sobre o prazo para comunicar a ANPD | Notificar agora, com informação parcial? |
| T+120 | Um cliente grande ameaça suspender o contrato se não receber explicações hoje | Comunicação com clientes: o quê, quem, quando |
| T+140 | Backups da unidade Norte estão íntegros, restauração estimada em 3 dias | Restaurar ou reconstruir? Qual a ordem? |

Tenha injects **de reserva** para acelerar uma discussão parada ou aprofundar onde o grupo está tranquilo demais.

## 4. Papéis no exercício

- **Facilitador:** conduz, entrega injects, faz perguntas, controla o tempo. Não responde pelos participantes.
- **Participantes:** atuam nos próprios cargos.
- **Avaliadores:** observam e anotam, contra os objetivos, sem interferir.
- **Simuladores (opcional):** fazem o papel de quem não está na sala (cliente, jornalista, atacante, seguradora).

### Dicas de facilitação

- Combine as regras no início: ambiente seguro, sem avaliação individual, "estamos testando o plano, não as pessoas".
- Faça perguntas abertas: "quem decide isso?", "onde está escrito?", "o que acontece se essa pessoa não atender?".
- Não deixe a discussão ficar técnica demais; registre o ponto e siga.
- Guarde 30 minutos para o *hot wash*: a conversa logo após o exercício, enquanto a memória está fresca.

## 5. Avaliação

Para cada objetivo, os avaliadores registram o que aconteceu e classificam:

| Objetivo | Resultado | Observação |
|---|---|---|
| Autoridade para desligar o faturamento | Parcialmente atingido | O diretor de operações decidiu, mas o plano diz que é o CISO |
| Acionar o retentor em até 2 h | Não atingido | Ninguém sabia onde estava o contrato |
| Canal alternativo | Atingido | Grupo de mensagens funcionou; faltavam 3 diretores |
| Notificação à ANPD | Atingido | Jurídico conduziu bem, com modelo pronto |

## 6. Relatório e plano de melhoria

O relatório pós-exercício (*after action report*) tem pontos fortes, lacunas e um **plano de melhoria** com dono e
prazo. Sem dono e prazo, o mesmo problema aparece no próximo exercício.

| Lacuna | Ação | Dono | Prazo |
|---|---|---|---|
| Autoridade de desligamento ambígua | Atualizar a tabela de decisões do plano e aprovar na diretoria | CISO | 30 dias |
| Contrato do retentor inacessível | Incluir contato e número do contrato na lista impressa | Coordenador de IR | 15 dias |
| Diretores fora do canal alternativo | Cadastrar e testar mensalmente | TI | 15 dias |

## Lições aprendidas sem culpados

O mesmo vale para incidentes reais. A reunião de lições aprendidas só funciona se as pessoas puderem contar o que
realmente aconteceu, inclusive os próprios erros. Por isso ela é **sem culpados** (*blameless*):

- o foco é no sistema (processo, ferramenta, informação disponível), não em quem errou;
- pergunte "o que tornou esse erro possível?" em vez de "quem errou?";
- registre o que funcionou bem, não só o que falhou;
- termine com ações concretas, dono e prazo, e acompanhe até fechar.

## Teste seu conhecimento

1. O que diferencia um bom inject de um inject fraco em um exercício executivo?
2. Para que serve a MSEL?
3. Por que a reunião de lições aprendidas deve ser sem culpados?

<details markdown="1">
<summary>Respostas</summary>

1. O bom inject força uma decisão difícil, com consequência para o negócio (parar operação, pagar, comunicar). O
   fraco só informa algo sem exigir escolha.
2. É o roteiro do facilitador: a lista de acontecimentos do cenário, na ordem e no tempo previstos, com a reação
   esperada de cada um, mais os injects de reserva.
3. Porque, com medo de punição, as pessoas escondem erros e as causas reais não aparecem. Focando no sistema, o
   time descobre o que precisa mudar para o erro não se repetir.

</details>

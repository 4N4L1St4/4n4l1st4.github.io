---
title: "Liderança técnica no SOC: o papel do N3, mentoria e trilha de evolução do time"
icone: people-arrows
date: 2026-12-10 19:30:00 -0300
categories: [Blue Team, N3]
tags: [blue team, liderança, mentoria, carreira, soc]
description: "O que se espera de um especialista N3, como mentorar analistas N1 e N2 sem virar gargalo, e como montar uma matriz de competências e uma trilha de evolução que o time consiga seguir."
image:
  path: /assets/img/posts/lideranca-tecnica-no-soc.webp
  alt: "Capa: Liderança técnica no SOC: o papel do N3, mentoria e trilha de evolução do time"
---

No N3 o trabalho deixa de ser só seu. Você continua resolvendo os casos mais difíceis, mas o seu maior impacto
passa a ser **o quanto o time inteiro melhora**: as regras que ficam, os processos que funcionam sem você e as
pessoas que sobem de nível. Um N3 que resolve tudo sozinho vira gargalo; um que forma o time multiplica a
capacidade do SOC.

## O que se espera de um N3

| Frente | Na prática |
|---|---|
| **Casos complexos** | Assume os incidentes graves e os que o N2 não fechou; é a referência técnica na sala de crise |
| **Engenharia de detecção** | Define padrões de regra, revisa *pull requests* do huntbook, prioriza cobertura pelo ATT&CK |
| **Arquitetura e telemetria** | Diz que logs faltam e por quê; participa das decisões de ferramentas |
| **Formação do time** | Mentoria, revisão de casos, materiais internos, avaliação técnica |
| **Ponte com a gestão** | Traduz risco técnico em impacto de negócio; propõe investimentos com evidência |
| **Melhoria contínua** | Transforma cada incidente e cada caçada em mudança de processo ou de regra |

Competências comportamentais pesam tanto quanto as técnicas: calma sob pressão, escrita clara, capacidade de dizer
"não sei ainda, vou descobrir" e de explicar o mesmo assunto para um analista e para um diretor.

## Mentoria sem virar gargalo

### 1. Diagnóstico

Antes de ensinar, descubra o ponto de partida de cada pessoa. Uma forma prática é pedir que ela investigue um
caso fechado (com resposta conhecida) explicando em voz alta o raciocínio. Em uma hora você vê o que ela domina,
onde trava e que hábitos tem.

### 2. Aprender fazendo, com rede de proteção

A regra **70-20-10** ajuda a dividir o tempo: cerca de 70% do aprendizado vem do trabalho real, 20% de
convivência e feedback, 10% de cursos. Na prática:

- **Sombra (*shadowing*):** o N1 acompanha o N2 ou o N3 em casos reais, depois inverte: ele conduz e o mais
  experiente observa.
- **Revisão de casos:** toda semana, 30 minutos para analisar um caso fechado do time: o que foi bem, o que
  faltou, que busca teria encurtado o caminho.
- **Delegação gradual:** primeiro a pessoa executa um passo do playbook, depois o playbook inteiro, depois decide
  sozinha com revisão posterior.
- **Desafios internos:** um caso preparado por mês (como os do [treino prático](/posts/treino-pratico-blue-team/)),
  resolvido em dupla.

### 3. Feedback que funciona

- **Específico e rápido:** "na triagem de ontem você fechou o alerta sem olhar o processo pai; olhe sempre" vale
  mais que "precisa ser mais cuidadoso" no fim do semestre.
- **Sobre o trabalho, não sobre a pessoa.**
- **Com o porquê:** explicar o raciocínio forma o critério; só corrigir forma dependência.

### 4. Escale o conhecimento

O que você explica duas vezes vira documento. O que vira documento três vezes vira playbook ou automação. Uma base
interna de conhecimento (wiki ou repositório) com "como investigar X" reduz as interrupções e deixa o
conhecimento no time quando alguém sai.

## Matriz de competências

Uma matriz deixa claro o que se espera em cada nível e transforma a evolução em algo objetivo. Exemplo resumido:

| Competência | N1 | N2 | N3 |
|---|---|---|---|
| Triagem de alertas | Segue o playbook, classifica corretamente | Ajusta o playbook, reduz falso positivo | Define a estratégia de alertas do SOC |
| Investigação | Analisa o evento do alerta | Reconstrói o incidente, define escopo | Conduz incidentes graves e coordena frentes |
| Logs e telemetria | Lê eventos comuns do Windows e Linux | Sysmon, PowerShell, nuvem | Define o que coletar e como |
| Detecção | Sugere melhorias | Escreve e testa regras Sigma | Gerencia a cobertura e o ciclo de vida das regras |
| Hunting | Executa caçadas documentadas | Cria hipóteses e caçadas novas | Define o programa de hunting |
| Forense | Coleta seguindo o procedimento | Analisa disco e memória | Casos complexos, laudos, apoio jurídico |
| Comunicação | Registra bem o ticket | Escreve relatório técnico | Relatório executivo, fala com a diretoria |

Avalie cada pessoa de 1 a 4 em cada linha, duas vezes por ano, junto com ela. As notas viram o plano de
desenvolvimento do semestre.

## Trilha de evolução

Para cada passagem de nível, defina **critérios observáveis**, não só tempo de casa:

**De N1 para N2**, por exemplo:
- conduziu sozinho 10 investigações de ponta a ponta, revisadas sem erros graves;
- escreveu 3 regras Sigma que foram para produção;
- documentou 2 caçadas no huntbook;
- apresentou um caso na revisão semanal.

**De N2 para N3**, por exemplo:
- coordenou a parte técnica de um incidente SEV2 ou maior;
- liderou uma melhoria de telemetria ou de processo com resultado medido;
- mentorou um N1 até ele cumprir os critérios de N2;
- escreveu um relatório executivo aprovado pela gestão.

## Cuidando do time

SOC é um ambiente de desgaste: alertas sem fim, turnos noturnos, pressão nos incidentes. O líder técnico ajuda a
prevenir esgotamento:

- ataque o **ruído** (cada regra que só gera falso positivo é uma fonte de cansaço);
- faça rodízio entre fila, hunting e projetos;
- depois de um incidente grave, garanta descanso e faça a reunião de lições aprendidas **sem culpados**;
- reconheça publicamente o trabalho bem feito.

## Teste seu conhecimento

1. Por que um N3 que resolve todos os casos difíceis sozinho pode ser um problema para o SOC?
2. Qual a vantagem de critérios observáveis na trilha de evolução, em vez de tempo de casa?
3. Que prática simples transforma a mentoria individual em conhecimento do time?

<details markdown="1">
<summary>Respostas</summary>

1. Porque vira gargalo e ponto único de falha: o time não evolui, os casos esperam por ele e o conhecimento vai
   embora se ele sair.
2. Deixam claro o que a pessoa precisa demonstrar, tornam a avaliação justa e transformam a promoção em um plano
   concreto de desenvolvimento.
3. Documentar o que é explicado mais de uma vez (base de conhecimento, playbooks, huntbook) e fazer revisões de
   casos em grupo.

</details>

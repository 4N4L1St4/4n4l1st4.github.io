---
title: "Comunicação com CISO, jurídico e negócio: traduzir risco técnico em decisão"
icone: bullhorn
date: 2026-12-10 20:10:00 -0300
categories: [Blue Team, N3]
tags: [blue team, comunicação, gestão de risco, lgpd, liderança]
description: "Quem são as partes interessadas da segurança e o que cada uma precisa ouvir, como transformar achados técnicos em risco de negócio, a comunicação durante incidentes, obrigações com a ANPD e os erros que fazem a segurança perder credibilidade."
image:
  path: /assets/img/posts/comunicacao-com-partes-interessadas.webp
  alt: "Capa: Comunicação com CISO, jurídico e negócio: traduzir risco técnico em decisão"
---

Um analista N3 pode encontrar o problema mais grave do ano e ainda assim nada mudar, porque explicou para a pessoa
errada, na linguagem errada, sem dizer o que precisava ser decidido. Comunicação é uma habilidade técnica do N3:
é ela que transforma investigação em orçamento, em mudança de processo e em decisões rápidas no meio de uma crise.

## Quem precisa ouvir o quê

| Parte interessada | O que importa para ela | O que levar |
|---|---|---|
| **CISO** | Risco, prioridades, recursos, imagem da área | Situação, impacto, opções com custo e prazo, recomendação |
| **Diretoria / conselho** | Impacto no negócio, dinheiro, reputação, obrigações | Uma página: o que aconteceu, o que pode acontecer, o que precisa ser decidido |
| **Jurídico** | Responsabilidade, prazos legais, contratos, provas | Fatos confirmados, dados afetados, linha do tempo, preservação de evidências |
| **Encarregado (DPO)** | Dados pessoais e direitos dos titulares | Que dados, de quantos titulares, risco para eles |
| **Áreas de negócio** | Continuidade da operação | O que vai parar, por quanto tempo, o que precisam fazer |
| **TI e infraestrutura** | O que executar e quando | Ações concretas, prioridade, janela, como validar |
| **Comunicação / RH** | Mensagem para imprensa, clientes, funcionários | Fatos aprovados, o que pode e o que não pode ser dito |

## Traduzindo técnica em risco

A diretoria não decide sobre "falha de execução remota com CVSS 9,8". Decide sobre **o que pode acontecer com o
negócio e quanto custa evitar**. Uma estrutura simples:

1. **O que encontramos** (uma frase, sem jargão).
2. **O que pode acontecer** (cenário realista, com impacto no negócio).
3. **Qual a probabilidade** (use a escala da aula de [relatórios](/posts/relatorios-tecnicos-e-executivos/)).
4. **Opções** (normalmente três: corrigir já, mitigar e corrigir depois, aceitar o risco), cada uma com custo,
   prazo e risco residual.
5. **Nossa recomendação** e o que precisamos que decidam.

| Em vez de | Diga |
|---|---|
| "O appliance de VPN tem a CVE-2026-XXXX, CVSS 9,8, no KEV." | "O equipamento que dá acesso remoto aos funcionários tem uma falha que criminosos já estão explorando para invadir empresas. Se for explorada aqui, o atacante entra na rede sem senha." |
| "Precisamos de EDR nos servidores." | "Hoje não vemos o que acontece em 40% dos servidores. No último incidente, isso atrasou a contenção em 2 dias. A solução custa R$ X por ano." |
| "Temos 3.000 vulnerabilidades." | "Temos 12 falhas que estão sendo exploradas no mundo agora, em sistemas expostos. Resolvemos 9 este mês; as 3 restantes dependem da parada do sistema Y." |

> Evite o medo como argumento (*FUD*). Exagerar o risco uma vez faz a diretoria desconfiar das próximas. Números,
> fatos e opções constroem credibilidade.
{: .prompt-warning }

## Durante um incidente

- **Uma fonte de verdade:** um único canal e um único documento de situação. Versões diferentes circulando geram
  decisões contraditórias.
- **Ritmo combinado:** atualizações em horários fixos, mesmo sem novidade (modelo na aula de
  [condução de incidentes](/posts/conduzindo-um-incidente/)).
- **Fato separado de hipótese:** "confirmamos" e "suspeitamos" nunca na mesma frase.
- **Diga o que não se sabe:** "ainda não sabemos se houve roubo de dados; teremos essa resposta amanhã às 10h" é
  melhor do que silêncio ou palpite.
- **Cuidado com o que se escreve:** e-mails e mensagens podem virar prova em processos. Escreva fatos, evite
  opiniões ("foi negligência") e envolva o jurídico na comunicação sensível.

## Obrigações de comunicação

- **ANPD e titulares (LGPD):** incidentes com dados pessoais que possam causar risco ou dano relevante aos titulares
  devem ser comunicados à ANPD e aos titulares. O regulamento da ANPD (Resolução CD/ANPD nº 15/2024) fixa o prazo
  de **três dias úteis** a partir do conhecimento de que o incidente afetou dados pessoais, permitindo complementar
  a informação depois. Veja também o post sobre [LGPD](/posts/lgpd-termo-confidencialidade/).
- **Reguladores do setor:** instituições financeiras, energia, telecomunicações, saúde e outros setores têm regras
  próprias de comunicação de incidentes.
- **Contratos:** muitos contratos com clientes e fornecedores exigem aviso em prazos curtos.
- **Seguro:** a apólice normalmente exige comunicação rápida à seguradora.

Mantenha uma tabela com todas essas obrigações, prazos e contatos dentro do plano de resposta. Descobrir o prazo no
meio da crise é perder o prazo.

## Fora do incidente: relatórios periódicos

A comunicação que mais constrói confiança é a recorrente. Um relatório mensal ou trimestral para a gestão pode ter:

- **principais riscos** e como mudaram desde o último período;
- **incidentes** relevantes, em duas linhas cada, com o aprendizado;
- **indicadores de tendência** (não de volume): tempo de detecção e de contenção, cobertura de telemetria,
  falhas do KEV corrigidas no prazo, contas privilegiadas com MFA resistente a phishing;
- **o que precisamos** da gestão (decisões, recursos, apoio a mudanças).

Evite métricas de vaidade, como "bloqueamos 2 milhões de ataques": não dizem se a empresa está mais segura.

## Teste seu conhecimento

1. Quais são os cinco elementos para apresentar um risco técnico à diretoria?
2. Por que "bloqueamos 2 milhões de ataques" é uma métrica ruim para a gestão?
3. Por que separar fato e hipótese é ainda mais importante nas mensagens escritas durante um incidente?

<details markdown="1">
<summary>Respostas</summary>

1. O que foi encontrado, o que pode acontecer, a probabilidade, as opções com custo, prazo e risco residual, e a
   recomendação com a decisão necessária.
2. Porque mede volume, não risco: não mostra se a empresa ficou mais protegida, se as falhas importantes foram
   corrigidas nem quanto tempo se leva para detectar e conter um ataque real.
3. Porque as mensagens orientam decisões e podem ser usadas depois em processos e auditorias. Uma suposição escrita
   como fato pode gerar decisões erradas e problemas legais.

</details>

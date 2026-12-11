---
title: "Análise de inteligência e atribuição: confiança, hipóteses concorrentes e bandeiras falsas"
icone: user-ninja
date: 2026-12-10 21:00:00 -0300
categories: [Blue Team, N3]
tags: [blue team, cti, atribuição, ach, vieses, diamond model]
description: "As técnicas de análise que separam um relatório sério de um palpite: avaliação de fontes (código do Almirantado), análise de hipóteses concorrentes, vieses cognitivos, níveis de atribuição, agrupamento de atividades e bandeiras falsas."
image:
  path: /assets/img/posts/analise-de-inteligencia-e-atribuicao.webp
  alt: "Capa: Análise de inteligência e atribuição: confiança, hipóteses concorrentes e bandeiras falsas"
---

No N2 você viu o [ciclo de inteligência e as fontes](/posts/cti-fundamentos-e-fontes/). No N3 o foco é a
**qualidade da análise**. Inteligência ruim não é a que falta dado: é a que tira conclusões fortes de evidências
fracas, ignora explicações alternativas ou se deixa levar pelo que o analista já esperava encontrar. Atribuição,
dizer *quem* está por trás de um ataque, é onde esses erros mais aparecem.

## Avaliando fontes e informações: o código do Almirantado

O **código do Almirantado** (também chamado sistema NATO) avalia separadamente a **fonte** e a **informação**:

| Fonte | Confiabilidade | | Informação | Credibilidade |
|---|---|---|---|---|
| A | Totalmente confiável | | 1 | Confirmada por outras fontes |
| B | Geralmente confiável | | 2 | Provavelmente verdadeira |
| C | Razoavelmente confiável | | 3 | Possivelmente verdadeira |
| D | Geralmente não confiável | | 4 | Duvidosa |
| E | Não confiável | | 5 | Improvável |
| F | Não é possível avaliar | | 6 | Não é possível avaliar |

Um IOC vindo do seu próprio EDR, confirmado na análise da amostra, é **A1**. Um post anônimo em fórum dizendo que
"o grupo X vai atacar bancos brasileiros" é **F3** ou pior. O MISP tem a taxonomia `admiralty-scale` para
registrar isso em cada atributo ([aula de MISP](/posts/misp-e-relatorio-de-inteligencia/)).

## Vieses que estragam a análise

| Viés | Como aparece no SOC |
|---|---|
| **Confirmação** | Procurar só as evidências que confirmam a primeira hipótese ("é o grupo X") e descartar as outras |
| **Ancoragem** | Ficar preso à primeira informação recebida (o primeiro relatório lido, o primeiro IOC) |
| **Espelhamento** | Supor que o atacante pensa como você ("ninguém atacaria isso, não tem valor") |
| **Disponibilidade** | Achar que o ataque é do tipo que está nas notícias da semana |
| **Autoridade** | Aceitar a conclusão porque veio de um fornecedor famoso, sem ver a evidência |

O antídoto não é "ser imparcial" por força de vontade. São **técnicas estruturadas** que obrigam a considerar
alternativas.

## Análise de hipóteses concorrentes (ACH)

Criada por Richards Heuer na CIA, a ACH inverte o raciocínio comum: em vez de procurar evidências **a favor** da
hipótese preferida, você procura evidências **contra** cada hipótese. Ganha a que tem menos inconsistências.

Exemplo: dados vazaram de um servidor de arquivos.

| Evidência | H1: atacante externo | H2: funcionário mal-intencionado | H3: erro de configuração (pasta pública) |
|---|---|---|---|
| Acesso feito com a conta de um funcionário | C | C | I |
| Logon de IP de VPN comercial, de madrugada | C | N | I |
| Mesmo IP fez 400 tentativas de senha em outras contas antes | C | I | I |
| Funcionário estava de férias, sem notebook | C | I | N |
| Pasta não tinha permissão pública | N | N | I |

C = consistente, I = inconsistente, N = neutro.

H2 tem duas inconsistências fortes e H3 tem quatro. H1 fica como a mais provável **e** você sabe exatamente que
evidências a sustentam. Os passos:

1. Liste **todas** as hipóteses razoáveis, inclusive as incômodas.
2. Liste as evidências e os argumentos relevantes.
3. Marque, para cada evidência, se é consistente ou inconsistente com cada hipótese.
4. Foque nas evidências que **diferenciam** as hipóteses (as que são consistentes com todas não ajudam).
5. Avalie a confiança e diga que evidência mudaria a conclusão.

## Níveis de atribuição

"Quem fez" tem várias camadas, com graus de dificuldade muito diferentes:

| Nível | Pergunta | Base | Dificuldade |
|---|---|---|---|
| **Técnico** | Esta atividade é a mesma de outros casos? | Infraestrutura, ferramentas, código, TTPs em comum | Possível para um bom time de CTI |
| **Grupo** | Que conjunto de operadores conduz essas atividades? | Agrupamento de muitos casos ao longo do tempo | Requer muitos dados (fornecedores, governos) |
| **Patrocinador** | Que Estado, empresa ou pessoa está por trás? | Inteligência de fontes humanas, investigações policiais, contexto geopolítico | Quase sempre fora do alcance de uma empresa |

Por isso os fornecedores primeiro **agrupam** atividades sob nomes provisórios (por exemplo, `UNC` na Mandiant e
`Storm-` na Microsoft) e só depois, com evidência suficiente, ligam a um grupo conhecido.

### Pivotando com o Modelo Diamante

O [Modelo Diamante](/posts/cti-fundamentos-e-fontes/) é a ferramenta do nível técnico: a partir de um vértice
(infraestrutura), você descobre outros (capacidade, vítimas). Exemplos de pivô:

- IP do C2 → DNS passivo → outros domínios no mesmo IP no mesmo período;
- certificado TLS do C2 → outros servidores com o mesmo certificado (Censys, Shodan);
- dados de registro do domínio → outros domínios do mesmo registrante;
- hash da amostra → amostras parecidas (`imphash`, código compartilhado);
- texto da nota de resgate ou do e-mail de phishing → outras campanhas.

Cada pivô tem um risco: infraestrutura compartilhada (nuvem, CDN, hospedagem barata) liga coisas que não têm nada
a ver. Quanto mais pivôs independentes apontam para o mesmo lugar, maior a confiança.

## Bandeiras falsas

Atacantes sofisticados plantam pistas para enganar a atribuição. O caso clássico é o **Olympic Destroyer**, o
malware que atacou a abertura dos Jogos Olímpicos de Inverno de 2018: ele continha trechos que imitavam
propositalmente o código de um grupo norte-coreano. A análise detalhada mostrou inconsistências e a atividade foi
depois atribuída por governos a um grupo da inteligência militar russa.

Sinais de alerta: pistas fáceis demais (comentários no código, palavras em um idioma), pistas contraditórias
entre si, e "assinaturas" de um grupo usadas fora do padrão habitual dele.

## Atribuição importa para o SOC?

Menos do que parece. Para defender, importam as **técnicas** e o **objetivo provável** (roubo de dados, ransomware,
espionagem, sabotagem), que definem prioridades de detecção e de resposta. Saber o nome do grupo ajuda a buscar
relatórios e a antecipar os próximos passos, mas raramente muda a contenção.

> Em relatórios, prefira "atividade **consistente com** o grupo X, com confiança média, com base em A, B e C" a
> "fomos atacados pelo grupo X". Atribuição errada, divulgada, tem consequências jurídicas e de reputação.
{: .prompt-warning }

## Teste seu conhecimento

1. Qual a ideia central da análise de hipóteses concorrentes?
2. Por que um mesmo IP de nuvem compartilhado é um pivô fraco?
3. Por que, para o SOC, o objetivo provável do atacante costuma importar mais do que o nome do grupo?

<details markdown="1">
<summary>Respostas</summary>

1. Procurar evidências que **contradizem** cada hipótese, em vez de evidências a favor da preferida. A hipótese mais
   provável é a com menos inconsistências relevantes.
2. Porque muitos clientes, legítimos e maliciosos, usam o mesmo IP ao longo do tempo. Ligar atividades por esse IP
   pode juntar coisas sem relação.
3. Porque o objetivo (ransomware, espionagem, roubo de dados) define o que proteger, o que detectar e como
   responder. O nome do grupo ajuda a pesquisar, mas raramente muda as ações.

</details>

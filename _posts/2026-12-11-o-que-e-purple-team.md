---
title: "O que é Purple Team: testar a defesa com ataques conhecidos"
icone: handshake
date: 2026-12-11 08:00:00 -0300
categories: [Purple Team, N1]
tags: [purple team, emulação, validação, gestão de vulnerabilidades, mitre att&ck]
description: "O papel do Purple Team, a diferença para pentest e Red Team, o ciclo testar-detectar-melhorar, e por que ele sustenta a gestão de vulnerabilidades reproduzindo técnicas e PoCs que já são conhecidas."
image:
  path: /assets/img/posts/o-que-e-purple-team.webp
  alt: "Capa: O que é Purple Team: testar a defesa com ataques conhecidos"
---

Durante todo o Blue Team, você escreveu regras, montou playbooks e desenhou arquiteturas. Fica uma pergunta
incômoda: **isso funciona de verdade?** A regra dispara quando o ataque acontece? O EDR bloqueia? O analista
entende o alerta? A correção da vulnerabilidade fechou mesmo a falha? O **Purple Team** existe para responder a
essas perguntas com evidência.

## Purple Team não é Red Team

| | Pentest | Red Team | **Purple Team** |
|---|---|---|---|
| Objetivo | Achar o máximo de falhas em um escopo | Testar se a empresa detecta e responde a um adversário realista, sem avisar o SOC | **Melhorar a detecção e a correção**, junto com o SOC |
| Origem dos ataques | Pesquisa do testador | Pesquisa e criatividade ofensiva | **Técnicas e PoCs já conhecidos** (ATT&CK, relatórios, CVEs publicadas) |
| Relação com a defesa | Relatório no fim | Adversária, às escondidas | **Colaborativa**, lado a lado, em tempo real |
| Resultado | Lista de vulnerabilidades | Narrativa da intrusão e lacunas | Regras criadas e testadas, controles validados, correções confirmadas |
| Frequência | Anual, por projeto | Esporádica | **Contínua** |

O Purple Team não precisa inventar ataques nem fazer pesquisa ofensiva do zero. Ele **pega o que já existe**:

- técnicas documentadas no MITRE ATT&CK, com testes prontos (Atomic Red Team);
- relatórios de CTI descrevendo o que os grupos relevantes fazem;
- vulnerabilidades com prova de conceito pública (CVEs, catálogo KEV);
- achados de pentests e do Red Team que precisam ser corrigidos e validados.

E transforma isso em **melhoria mensurável da defesa**.

## O ciclo

```text
 ┌──────────────┐   ┌──────────────┐   ┌──────────────┐   ┌──────────────┐
 │ 1. Escolher  │──▶│ 2. Executar  │──▶│ 3. Observar  │──▶│ 4. Melhorar  │
 │ técnica/CVE  │   │ em ambiente  │   │ o que a      │   │ regra,       │
 │ (CTI, KEV,   │   │ controlado   │   │ defesa viu   │   │ controle,    │
 │ pentest)     │   │              │   │ e fez        │   │ correção     │
 └──────────────┘   └──────────────┘   └──────────────┘   └──────┬───────┘
        ▲                                                         │
        └───────────────── 5. Repetir o teste (reteste) ◀────────┘
```

Para cada teste, o resultado é classificado:

| Resultado | Significado |
|---|---|
| **Bloqueado** | Um controle impediu a técnica |
| **Alertado** | A técnica funcionou, mas gerou alerta acionável |
| **Registrado** | Há log, mas nenhum alerta: dá para caçar, não para detectar |
| **Nada** | Nenhum rastro: lacuna de visibilidade |

O objetivo de cada rodada é mover técnicas para cima nessa tabela.

## Purple Team e gestão de vulnerabilidades

Uma parte central do trabalho é **sustentar o ciclo de gestão de vulnerabilidades**:

1. Uma vulnerabilidade nova aparece (scanner, KEV, alerta da CTI).
2. O Purple Team **reproduz o PoC público em laboratório** para entender o que ela permite, que rastro deixa e
   qual a correção certa.
3. Verifica, de forma **não destrutiva**, se os sistemas da empresa estão expostos.
4. Cria ou testa a **detecção** da exploração, para cobrir o período até a correção.
5. Depois da correção, faz o **reteste**: a falha está mesmo fechada?

Isso transforma a gestão de vulnerabilidades de uma planilha de CVEs em um processo com evidência. As aulas do
[Purple Team N2](/posts/ciclo-de-gestao-de-vulnerabilidades/) aprofundam esse ciclo.

## Quem participa

| Papel | Responsabilidade |
|---|---|
| Operador (pode ser do próprio SOC) | Executa os testes conforme o plano |
| Analista do SOC | Observa os alertas, faz triagem como faria em um caso real |
| Engenheiro de detecção | Ajusta e cria regras durante o exercício |
| CTI | Escolhe técnicas e CVEs relevantes para a empresa |
| Infraestrutura / donos dos sistemas | Aplicam e validam correções |
| Coordenador | Plano, autorização, registro de resultados |

## Regras básicas

> O Purple Team usa técnicas de ataque **reais**. Todo teste precisa de **autorização por escrito**, escopo
> definido, ambiente adequado (laboratório primeiro, produção só com testes seguros e combinados) e um plano para
> desfazer o que foi feito. A aula de [escopo e regras de engajamento](/posts/escopo-e-regras-de-engajamento/)
> trata disso em detalhe.
{: .prompt-danger }

## Teste seu conhecimento

1. Qual a principal diferença entre Red Team e Purple Team quanto à relação com o SOC?
2. Por que o Purple Team não precisa fazer pesquisa ofensiva do zero?
3. Qual o papel do Purple Team depois que uma vulnerabilidade é corrigida?

<details markdown="1">
<summary>Respostas</summary>

1. O Red Team atua às escondidas para testar a detecção e a resposta reais; o Purple Team trabalha junto com o SOC,
   em tempo real, para melhorar a detecção.
2. Porque o objetivo é validar e melhorar a defesa contra o que já é conhecido: técnicas do ATT&CK, testes prontos,
   relatórios de CTI e PoCs públicos de vulnerabilidades.
3. Fazer o reteste: reproduzir de novo a exploração (ou a verificação) para confirmar que a falha foi realmente
   fechada.

</details>

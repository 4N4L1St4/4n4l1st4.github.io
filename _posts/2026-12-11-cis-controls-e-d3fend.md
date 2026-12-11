---
title: "CIS Controls v8, NIST CSF 2.0 e MITRE D3FEND: autoavaliação e base de arquitetura"
icone: list-check
date: 2026-12-10 22:40:00 -0300
categories: [Blue Team, N3]
tags: [blue team, cis controls, nist csf, d3fend, maturidade, governança]
description: "Como usar os 18 CIS Controls e seus grupos de implementação como base prática, o NIST CSF 2.0 para falar com a gestão, o D3FEND para ligar defesas a técnicas de ataque, e um roteiro de autoavaliação com evidências."
image:
  path: /assets/img/posts/cis-controls-e-d3fend.webp
  alt: "Capa: CIS Controls v8, NIST CSF 2.0 e MITRE D3FEND: autoavaliação e base de arquitetura"
---

"Estamos seguros?" é uma pergunta impossível de responder sem uma régua. Frameworks são essas réguas. Cada um
serve a um propósito: o **CIS Controls** diz *o que fazer*, em ordem prática; o **NIST CSF** organiza o programa e
conversa com a gestão; o **MITRE D3FEND** liga cada defesa às técnicas de ataque que ela enfrenta. O N3 usa os três
para avaliar o estado atual e sustentar a [proposta de arquitetura](/posts/zero-trust-e-arquitetura-defensiva/).

## CIS Controls v8

São 18 controles com salvaguardas específicas, ordenados pelo que mais reduz risco na prática:

| # | Controle | # | Controle |
|---|---|---|---|
| 1 | Inventário de ativos | 10 | Defesas contra malware |
| 2 | Inventário de software | 11 | Recuperação de dados |
| 3 | Proteção de dados | 12 | Gestão da infraestrutura de rede |
| 4 | Configuração segura | 13 | Monitoramento e defesa da rede |
| 5 | Gestão de contas | 14 | Conscientização e treinamento |
| 6 | Gestão de controle de acesso | 15 | Gestão de provedores de serviço |
| 7 | Gestão contínua de vulnerabilidades | 16 | Segurança de software de aplicação |
| 8 | Gestão de logs de auditoria | 17 | Gestão de resposta a incidentes |
| 9 | Proteção de e-mail e navegador | 18 | Testes de intrusão |

### Grupos de implementação

As salvaguardas são divididas em três **grupos de implementação** (IG), que dizem por onde começar:

- **IG1 - higiene cibernética básica:** o mínimo para qualquer empresa (inventário, MFA, backup, atualização,
  antimalware, logs básicos). É o que barra a maioria dos ataques oportunistas.
- **IG2:** para empresas com equipe de TI e dados sensíveis; adiciona, por exemplo, centralização de logs e
  gestão de vulnerabilidades mais rigorosa.
- **IG3:** para quem enfrenta atacantes sofisticados; inclui testes de intrusão, monitoramento avançado e
  segmentação fina.

Um erro comum é investir em itens de IG3 (ferramentas avançadas) com o IG1 incompleto (inventário desatualizado,
backups nunca testados).

## NIST CSF 2.0

O *Cybersecurity Framework* organiza o programa em seis funções: **Governar** (nova na versão 2.0), **Identificar**,
**Proteger**, **Detectar**, **Responder** e **Recuperar**. É menos prescritivo que o CIS, mas é a linguagem que
diretorias, auditores e seguradoras entendem. Uma prática útil: avaliar cada função em níveis de 1 a 4 (parcial,
informado pelo risco, repetível, adaptativo) e mostrar o estado atual e o desejado em um gráfico de radar.

| Função | Pergunta para a diretoria |
|---|---|
| Governar | Há responsáveis, política e orçamento para riscos cibernéticos? |
| Identificar | Sabemos o que temos e o que é crítico? |
| Proteger | Os controles básicos estão em vigor? |
| Detectar | Veríamos um ataque em andamento? |
| Responder | Sabemos agir e comunicar? |
| Recuperar | Em quanto tempo voltamos a operar? |

## MITRE D3FEND

O **D3FEND** é o "outro lado" do ATT&CK: um catálogo de **técnicas defensivas** organizado em táticas (modelar,
endurecer, detectar, isolar, enganar, expulsar e restaurar) e ligado às técnicas de ataque que cada defesa
enfrenta. Exemplos:

| Técnica defensiva (D3FEND) | Tática | Enfrenta (ATT&CK) |
|---|---|---|
| Autenticação multifator | Endurecer | Contas válidas (T1078), força bruta (T1110) |
| Análise de criação de processos | Detectar | Interpretadores (T1059), execução pelo usuário (T1204) |
| Isolamento de rede | Isolar | Movimento lateral (T1021) |
| Credenciais isca (*honeytokens*) | Enganar | Roubo de credenciais (T1003), descoberta de contas (T1087) |
| Restauração de backup | Restaurar | Cifragem para impacto (T1486) |

Use-o na direção prática: pegue as técnicas prioritárias do perfil de ameaça (aula de
[APTs](/posts/apts-e-grupos-de-ameaca/)), veja no D3FEND as defesas que as enfrentam e confira quais você tem.

## Roteiro de autoavaliação

1. **Escopo:** a empresa inteira ou um ambiente (por exemplo, a rede industrial).
2. **Régua:** salvaguardas do CIS IG1 e IG2 como base; funções do CSF para o resumo executivo.
3. **Evidência para cada resposta.** "Temos MFA" não vale; "MFA ativo para 96% das contas, exceções listadas no
   anexo" vale. Evidências: relatórios de ferramentas, configurações, amostras, resultados de testes.
4. **Validação prática:** sempre que possível, teste em vez de perguntar. Um exercício do Purple Team mostra se a
   detecção do controle 13 funciona de verdade (aula de [Atomic Red Team](/posts/atomic-red-team/)).
5. **Pontuação** por salvaguarda: não implementado, parcial, implementado, implementado e testado.
6. **Lacunas priorizadas** pelo risco (perfil de ameaça) e pelo esforço, que viram as ondas da proposta de
   arquitetura.
7. **Repetir** anualmente, comparando a evolução.

Exemplo de linha da planilha de avaliação:

| Salvaguarda | IG | Situação | Evidência | Lacuna | Ação |
|---|---|---|---|---|---|
| 11.4 Manter uma cópia isolada dos dados de recuperação | 1 | Parcial | Backup em fita semanal; backup diário online acessível pelo domínio | Backup diário vulnerável a ransomware | Repositório imutável com credenciais fora do AD (onda 1) |

## Teste seu conhecimento

1. Por que começar pelo IG1 do CIS antes de investir em ferramentas avançadas?
2. Para que público o NIST CSF é especialmente útil?
3. Como o D3FEND ajuda a priorizar defesas?

<details markdown="1">
<summary>Respostas</summary>

1. Porque o IG1 cobre a higiene básica que barra a maioria dos ataques oportunistas. Ferramentas avançadas perdem
   valor se o inventário, os backups e as atualizações não estão em ordem.
2. Para diretoria, auditoria, seguradoras e reguladores: organiza o programa em funções fáceis de entender e
   comparar ao longo do tempo.
3. Ligando cada defesa às técnicas de ataque que ela enfrenta. Partindo das técnicas mais relevantes para a
   empresa, você vê quais defesas faltam.

</details>

---
title: "Ciclo de gestão de vulnerabilidades: descobrir, priorizar com KEV e EPSS, corrigir e retestar"
icone: arrows-rotate
date: 2026-12-11 09:00:00 -0300
categories: [Purple Team, N2]
tags: [purple team, gestão de vulnerabilidades, cve, cvss, epss, kev, ssvc, patch]
description: "O ciclo completo de gestão de vulnerabilidades e onde o Purple Team entra: inventário, descoberta, priorização além do CVSS (KEV, EPSS, SSVC, exposição e criticidade), prazos, exceções, mitigação compensatória, reteste e métricas."
image:
  path: /assets/img/posts/ciclo-de-gestao-de-vulnerabilidades.webp
  alt: "Capa: Ciclo de gestão de vulnerabilidades: descobrir, priorizar com KEV e EPSS, corrigir e retestar"
---

Um scanner de vulnerabilidades encontra milhares de achados por mês. Nenhuma equipe corrige tudo. A gestão de
vulnerabilidades é a disciplina de decidir **o que corrigir primeiro, até quando, e provar que foi corrigido**. O
Purple Team é peça-chave nesse ciclo porque transforma "a CVE existe" em "a CVE é explorável aqui, deixa este
rastro e foi realmente fechada".

## O ciclo

```text
Inventário ─▶ Descoberta ─▶ Priorização ─▶ Correção ou mitigação ─▶ Reteste ─▶ Métricas
     ▲                                                                            │
     └────────────────────────────────────────────────────────────────────────────┘
```

| Fase | Pergunta | Quem |
|---|---|---|
| Inventário | O que temos e quem é o dono? | TI, CMDB, ASM |
| Descoberta | Que falhas existem? | Scanners, CTI, avisos de fabricantes, pentest |
| Priorização | O que corrigir primeiro? | Gestão de vulnerabilidades + CTI + **Purple Team** |
| Correção | Como fechar? | Donos dos sistemas |
| Reteste | Fechou mesmo? | Scanner + **Purple Team** |
| Métricas | Estamos melhorando? | Gestão |

## Descoberta

- **Scanners autenticados** (Tenable Nessus, Qualys, Rapid7, OpenVAS/Greenbone): verificam versões instaladas por
  dentro. Varreduras sem credenciais acham muito menos.
- **Agentes** de inventário de software e do EDR, que listam versões continuamente.
- **Avisos** de fabricantes e do CTIR Gov/CERT.br, alertas da CTI.
- **Achados de pentest e Red Team**.
- **ASM** para o que está exposto à internet (aula de
  [superfície de ataque](/posts/superficie-de-ataque-externa/)).

## Priorização: além do CVSS

O **CVSS** mede a gravidade técnica da falha, não o risco para a empresa. Muitas CVEs "críticas" nunca são
exploradas; algumas "médias" são exploradas em massa. Combine sinais:

| Sinal | O que diz | Onde obter |
|---|---|---|
| **CISA KEV** | A falha **já é explorada** na prática | Catálogo público da CISA (JSON) |
| **EPSS** | Probabilidade estimada de exploração nos próximos 30 dias (0 a 1) | API pública da FIRST |
| **PoC público** | Há código de exploração disponível | Bases de exploits, avisos, CTI |
| **Exposição** | O ativo está na internet? Acessível por usuários comuns? | ASM, arquitetura |
| **Criticidade do ativo** | O que se perde se ele cair? | Inventário e análise de impacto no negócio |
| **Controles compensatórios** | WAF, segmentação, EDR reduzem o risco? | Arquitetura, testes do Purple |

Exemplo de consulta aos dois sinais públicos:

```bash
# A CVE está no KEV?
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
  | jq '.vulnerabilities[] | select(.cveID=="CVE-2024-3400") | {cveID, vendorProject, dateAdded, dueDate}'

# Probabilidade EPSS
curl -s 'https://api.first.org/data/v1/epss?cve=CVE-2024-3400' | jq '.data[0] | {cve, epss, percentile}'
```

O modelo **SSVC** (CISA) formaliza a decisão em uma árvore com perguntas como "há exploração?", "é automatizável?",
"qual o impacto na missão?", e resulta em ações: acompanhar, acompanhar de perto, atender, agir imediatamente.

### Uma política simples de prazos

| Situação | Prazo sugerido |
|---|---|
| No KEV **e** exposta à internet | 48 a 72 horas (ou mitigar imediatamente) |
| No KEV, interna | 15 dias |
| EPSS alto ou PoC público, ativo crítico | 30 dias |
| Demais críticas e altas | 60 a 90 dias |
| Médias e baixas | Ciclo normal de atualização |

## Onde o Purple Team entra

1. **Validar a explorabilidade:** reproduzir o PoC em laboratório (aula de
   [reproduzir PoC](/posts/reproduzir-poc-em-laboratorio/)) e confirmar se a configuração da empresa é afetada.
   Muitas CVEs só se aplicam com um módulo ou opção específica.
2. **Verificar a exposição real** sem causar dano (aula de
   [validar exposição](/posts/validar-exposicao-sem-dano/)).
3. **Criar detecção** da exploração para cobrir a janela até a correção.
4. **Testar a mitigação compensatória**: a regra do WAF bloqueia mesmo o PoC?
5. **Retestar** depois da correção: o scanner diz "corrigido", mas o PoC também falha?

## Exceções e mitigações

Nem tudo pode ser corrigido no prazo (sistema legado, fornecedor sem correção, janela de parada). Uma exceção
precisa de:

- justificativa e **dono do risco** (gestor do negócio, não a TI);
- **mitigação compensatória** testada (isolamento, regra de WAF, desativar o recurso vulnerável);
- **detecção** específica ativa;
- **data de validade** da exceção.

## Métricas

- Tempo médio de correção (MTTR) por severidade e por situação (KEV, exposta).
- Porcentagem de vulnerabilidades do KEV corrigidas dentro do prazo.
- Idade das vulnerabilidades abertas (quantas estão abertas há mais de 90 dias).
- Cobertura do scanner (ativos varridos ÷ ativos do inventário).
- Exceções vencidas.
- **Reincidência:** vulnerabilidades que voltam depois de corrigidas (imagem antiga, servidor restaurado).

## Teste seu conhecimento

1. Por que o CVSS sozinho não é suficiente para priorizar?
2. O que o catálogo KEV informa que o EPSS não informa?
3. Por que o reteste do Purple Team complementa o resultado do scanner?

<details markdown="1">
<summary>Respostas</summary>

1. Porque mede a gravidade técnica, não a probabilidade de exploração nem o contexto da empresa (exposição,
   criticidade, controles). Muitas falhas críticas nunca são exploradas.
2. O KEV confirma que a falha já foi explorada na prática; o EPSS é uma estimativa de probabilidade futura.
3. Porque o scanner muitas vezes só verifica a versão. O reteste com o PoC confirma que a exploração realmente
   deixou de funcionar, e pega casos de correção incompleta ou mitigação que não funciona.

</details>

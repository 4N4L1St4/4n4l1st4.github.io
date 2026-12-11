---
title: "Produtos de inteligência: ler relatórios de fornecedores e escrever para cada público"
icone: newspaper
date: 2026-12-10 21:30:00 -0300
categories: [Blue Team, N3]
tags: [blue team, cti, relatório, mandiant, dragos, cisa, threat assessment]
description: "Como ler criticamente relatórios da Mandiant, Dragos, CISA e outros, e os quatro produtos que um time de CTI entrega: alerta rápido, perfil de ameaça, avaliação estratégica e pacote de detecção."
image:
  path: /assets/img/posts/produtos-de-inteligencia.webp
  alt: "Capa: Produtos de inteligência: ler relatórios de fornecedores e escrever para cada público"
---

No N2 você aprendeu o [mini-relatório de inteligência](/posts/misp-e-relatorio-de-inteligencia/). No N3 o time de
CTI precisa de um **catálogo de produtos**, cada um com público, formato e ritmo definidos, e precisa saber
consumir o enorme volume de relatórios publicados por fornecedores e governos sem copiar conclusões que não se
aplicam à empresa.

## Lendo relatórios de fornecedores

| Fonte | O que oferece |
|---|---|
| **Mandiant (Google)** | Relatório anual *M-Trends* com tempos de permanência e vetores de entrada; análises de grupos e campanhas |
| **Dragos** | Ameaças a sistemas industriais (OT/ICS): energia, água, manufatura; relatório anual *Year in Review* |
| **CISA e parceiros** | *Advisories* conjuntos com técnicas, IOCs e mitigações; catálogo KEV |
| **Microsoft, CrowdStrike, Unit 42, Talos, ESET, Kaspersky, Sophos** | Relatórios anuais e análises de campanhas |
| **The DFIR Report** | Intrusões reconstruídas passo a passo, ótimas para hunting |

### Leitura crítica

Para cada relatório, pergunte:

1. **Qual a base de dados?** Um fornecedor de resposta a incidentes vê os casos graves que chegaram a ele; um
   fornecedor de EDR vê os próprios clientes. Ambos são amostras enviesadas.
2. **Fato ou avaliação?** "Observamos" é diferente de "avaliamos com confiança moderada".
3. **Aplica-se a nós?** Setor, região, tamanho, tecnologias.
4. **O que é acionável?** Técnicas para caçar, configurações para revisar, IOCs ainda válidos.
5. **Interesse comercial?** Relatórios também vendem produtos. Separe a análise da propaganda.

Uma rotina simples: cada relatório lido gera uma ficha de meia página com resumo, relevância (alta, média, baixa)
e ações (caçada, regra, recomendação), registrada na plataforma de CTI.

## Os quatro produtos de um time de CTI

| Produto | Público | Ritmo | Conteúdo |
|---|---|---|---|
| **Alerta rápido** (*flash*) | SOC, TI, gestão de vulnerabilidades | Quando necessário, em horas | Ameaça nova e relevante, o que fazer agora |
| **Perfil de ameaça** | SOC, engenharia de detecção, Purple Team | Semestral, por ator ou tipo de ataque | Quem, como, técnicas, detecções existentes e lacunas |
| **Avaliação estratégica** (*threat assessment*) | Diretoria, CISO | Anual ou semestral | Panorama das ameaças ao negócio e recomendações de investimento |
| **Pacote de detecção** | Engenharia de detecção, SOC | Com cada perfil ou campanha | Regras Sigma, consultas de hunting, testes, IOCs com validade |

### Alerta rápido

Curto, com TLP, e respondendo três coisas: **o que está acontecendo, por que nos importa, o que fazer**.

```text
TLP:AMBER · ALERTA CTI 2026-017 · 11/12/2026 09:30 · Confiança: alta

O QUE: Exploração em massa de falha no appliance de transferência de arquivos ZZZ (CVE-2026-XXXX), incluída
hoje no KEV. Grupo de extorsão rouba dados sem cifrar.
POR QUE NOS IMPORTA: Temos 2 appliances ZZZ expostos (sistemas de troca de arquivos com fornecedores).
O QUE FAZER:
1. Infraestrutura: aplicar a correção hoje ou retirar da internet até a correção.
2. SOC: caçar nos últimos 30 dias os indicadores e o padrão de requisição do anexo A.
3. CTI: acompanhar e atualizar este alerta em 24 h.
```

### Perfil de ameaça

Estrutura sugerida para "Ransomware contra o setor de saneamento", por exemplo:

1. **Resumo** e nível de ameaça para a empresa.
2. **Atores** relevantes e motivação (aula de [APTs e grupos](/posts/apts-e-grupos-de-ameaca/)).
3. **Cadeia típica** de ataque com técnicas ATT&CK e exemplos reais.
4. **Nossa exposição**: ativos que esses atores costumam explorar e o estado de cada um.
5. **Cobertura de detecção**: camada do Navigator com o que vemos e o que não vemos.
6. **Recomendações** priorizadas, com dono.

### Avaliação estratégica

Para a diretoria, a pergunta é "onde investir". Use linguagem de risco (aula de
[comunicação](/posts/comunicacao-com-partes-interessadas/)): ameaças mais prováveis, impacto potencial, como
estamos preparados, o que muda o quadro. Uma ou duas páginas, com um anexo técnico para quem quiser detalhes.

## Medindo o valor da CTI

- Requisitos de inteligência (PIRs) atendidos e no prazo.
- Ações geradas: regras criadas, vulnerabilidades priorizadas, caçadas realizadas a partir de produtos de CTI.
- Incidentes em que a CTI encurtou a investigação.
- Feedback dos consumidores (SOC, gestão): os produtos foram úteis?

## Teste seu conhecimento

1. Por que um relatório anual de um fornecedor de resposta a incidentes não representa todas as empresas?
2. Quais são as três perguntas que um alerta rápido precisa responder?
3. Que produto de CTI alimenta diretamente o trabalho do Purple Team?

<details markdown="1">
<summary>Respostas</summary>

1. Porque reflete só os casos que chegaram a esse fornecedor, geralmente os mais graves e de clientes de certos
   setores e tamanhos. É uma amostra enviesada.
2. O que está acontecendo, por que importa para a empresa e o que fazer agora.
3. O perfil de ameaça (e o pacote de detecção), que lista as técnicas dos atores relevantes e as lacunas de
   detecção a serem testadas e corrigidas.

</details>

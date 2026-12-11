---
title: "Segurança da Informação: CIA, ameaça, vulnerabilidade, risco e controles"
icone: shield-halved
date: 2026-12-10 08:00:00 -0300
categories: [Fundamentos, Conceitos]
tags: [fundamentos, cia, risco, controles]
description: "O vocabulário básico de toda a área: o que proteger, do que proteger e como medir e reduzir o risco."
image:
  path: /assets/img/posts/seguranca-da-informacao.webp
  alt: "Capa: Segurança da Informação: CIA, ameaça, vulnerabilidade, risco e controles"
---

Antes de falar de SIEM, malware ou pentest, é preciso dominar cinco palavras: **ativo**, **ameaça**,
**vulnerabilidade**, **risco** e **controle**. Todo o resto da área é construído em cima delas.

## O que é Segurança da Informação

É o conjunto de **políticas, processos e tecnologias** que protege a informação, esteja ela num servidor,
num papel ou na cabeça de um funcionário, contra acesso indevido, alteração e indisponibilidade.

> Segurança da informação é mais ampla que "segurança cibernética": inclui pessoas, processos,
> contratos e o ambiente físico, não só computadores.
{: .prompt-info }

## A tríade CIA

| Pilar | Pergunta que responde | Exemplo de quebra | Exemplo de controle |
|---|---|---|---|
| **C**onfidencialidade | Só quem deve consegue ler? | Vazamento de base de clientes | Criptografia, controle de acesso, MFA |
| **I**ntegridade | O dado é o original, sem alteração indevida? | Alteração do valor de um boleto | Hash, assinatura digital, logs de auditoria |
| **D**isponibilidade (*Availability*) | Está acessível quando preciso? | Ransomware, DDoS | Backup, redundância, balanceamento |

Na prática, toda decisão de segurança é um equilíbrio entre os três. Um cofre sem chave tem confidencialidade
máxima e disponibilidade zero.

Dois conceitos costumam complementar a tríade:

- **Autenticidade**: garantir que quem diz ser, é (login, certificados).
- **Não repúdio**: o autor não consegue negar que fez a ação (assinatura digital, trilha de auditoria).

## Ativo, ameaça e vulnerabilidade

- **Ativo**: qualquer coisa que tenha valor para a organização: dados, servidores, sistemas, pessoas, reputação.
- **Vulnerabilidade**: uma fraqueza no ativo. Exemplo: servidor sem atualização, senha fraca, funcionário sem treinamento.
- **Ameaça**: algo ou alguém que pode explorar a vulnerabilidade. Exemplo: grupo de ransomware, funcionário insatisfeito, enchente.

Ameaças comuns:

| Tipo | Exemplos |
|---|---|
| Malware | Vírus, worm, trojan, ransomware, infostealer |
| Ataques de rede | DDoS, sniffing, spoofing, man-in-the-middle |
| Engenharia social | Phishing, vishing (telefone), pretexting |
| Ameaça interna | Usuário malicioso ou negligente |
| Exploração de falhas | CVEs conhecidas, zero-day |

## Risco

Risco é a **chance de uma ameaça explorar uma vulnerabilidade** combinada com o **impacto** que isso causaria.
A forma mais usada (ISO 27005, NIST) é:

```text
Risco = Probabilidade × Impacto
```

A **probabilidade** sobe quando existe a vulnerabilidade **e** uma ameaça capaz de explorá-la. Por isso também
se vê a forma `Risco = Ameaça × Vulnerabilidade × Impacto`: sem qualquer um dos três, o risco tende a zero.

**Exemplo:** um servidor web exposto à internet com uma falha crítica conhecida (vulnerabilidade), explorada
ativamente por grupos de ransomware (ameaça), que hospeda o sistema de vendas (impacto alto). Risco **alto**.
O mesmo servidor, sem a falha, ou isolado da internet, tem risco bem menor.

Diante de um risco, a organização pode:

| Estratégia | O que significa |
|---|---|
| **Mitigar** | Aplicar controles para reduzir (ex.: corrigir a falha) |
| **Transferir** | Passar o impacto financeiro (ex.: seguro cibernético) |
| **Evitar** | Deixar de fazer a atividade arriscada |
| **Aceitar** | Assumir conscientemente, com registro e aprovação |

## Controles

Controle é qualquer medida que reduz risco. Classificamos de duas formas.

**Pela função:**

| Tipo | Objetivo | Exemplos |
|---|---|---|
| Preventivo | Impedir que aconteça | Firewall, MFA, política de senhas |
| Detectivo | Perceber que está acontecendo | SIEM, IDS, alertas, revisão de logs |
| Corretivo | Reduzir o dano e restaurar | Backup, plano de resposta, restauração |
| Dissuasivo | Desencorajar o atacante | Avisos de monitoramento, câmeras |
| Compensatório | Substituir um controle que não dá para aplicar | Isolar em VLAN um sistema legado que não recebe patch |

**Pela natureza:**

- **Técnicos**: antivírus, criptografia, firewall.
- **Administrativos**: políticas, treinamentos, processos.
- **Físicos**: catraca, sala-cofre, câmeras.

## Por que isso importa no dia a dia

Um analista que domina esses conceitos consegue:

- classificar um incidente corretamente (foi quebra de confidencialidade? de disponibilidade?);
- priorizar alertas pelo **risco**, não pelo barulho;
- justificar para a gestão por que um controle é necessário;
- escolher o controle certo: nem toda falha se resolve com mais uma ferramenta.

## Teste seu conhecimento

1. Um ataque de ransomware que criptografa os arquivos e também publica os dados roubados quebra quais pilares da CIA?
2. Um SIEM gerando alertas é um controle de que tipo?
3. Se a empresa contrata um seguro cibernético, qual estratégia de tratamento de risco está usando?

<details markdown="1">
<summary>Respostas</summary>

1. Disponibilidade (arquivos inacessíveis) e confidencialidade (vazamento). Se alterar dados, integridade também.
2. Detectivo.
3. Transferir.

</details>

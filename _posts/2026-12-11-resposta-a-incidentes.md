---
title: "Resposta a incidentes: o ciclo do NIST na prática"
icone: truck-medical
date: 2026-12-11 08:50:00 -0300
categories: [Blue Team, N1]
tags: [blue team, resposta a incidentes, nist, csirt]
description: "As fases da resposta a incidentes, o que fazer em cada uma, o que muda no NIST SP 800-61 revisão 3 e os erros que mais atrapalham uma investigação."
image:
  path: /assets/img/posts/resposta-a-incidentes.webp
  alt: "Capa: Resposta a incidentes: o ciclo do NIST na prática"
---

Incidente é quando um evento de segurança **de fato** afeta (ou ameaça afetar) a confidencialidade, a integridade
ou a disponibilidade. Responder bem é seguir um processo conhecido de antemão, com papéis definidos. Improvisar
na hora custa caro.

## O ciclo clássico (NIST SP 800-61 rev. 2)

```text
 Preparação ──> Detecção e Análise ──> Contenção, Erradicação e Recuperação ──> Pós-incidente
                      ^                              │                               │
                      └──────────────────────────────┘                               │
                      └──────────────────────────────────────────────────────────────┘
```

As setas de volta são importantes: durante a contenção você descobre coisas novas e volta a analisar, e o
pós-incidente melhora a preparação para o próximo.

### 1. Preparação

O que precisa existir **antes**:

- Plano de resposta aprovado pela direção, com quem decide o quê (pode desligar um servidor de produção?).
- Contatos atualizados: TI, jurídico, comunicação, DPO, fornecedores, seguradora, autoridades.
- Logs habilitados e centralizados, com retenção suficiente (pelo menos 90 dias online).
- Ferramentas prontas: EDR com isolamento, acesso ao SIEM, kit de coleta forense.
- **Playbooks** para os incidentes mais prováveis (phishing, malware, conta comprometida, ransomware).
- Backups offline e **testados**.

### 2. Detecção e análise

1. **Triagem:** é um incidente ou falso positivo? Com contexto (usuário, ativo, horário), quase sempre dá para decidir em minutos.
2. **Escopo:** quais máquinas, contas e dados estão envolvidos? Procure o mesmo IOC em todo o ambiente.
3. **Classificação e severidade:** tipo de incidente e impacto. Isso define quem é acionado.
4. **Linha do tempo:** registre tudo com horário (e fuso!). Ela será a base do relatório.

### 3. Contenção, erradicação e recuperação

| Etapa | Objetivo | Exemplos |
|---|---|---|
| **Contenção** | Parar o avanço | Isolar a máquina pelo EDR, desabilitar a conta, revogar sessões, bloquear IP/domínio |
| **Erradicação** | Remover a causa | Remover persistências, apagar malware, corrigir a falha explorada, trocar credenciais |
| **Recuperação** | Voltar a operar com segurança | Restaurar de backup limpo, reconectar aos poucos, monitorar com atenção redobrada |

> **Colete evidências antes de limpar.** Memória RAM, logs locais e o binário malicioso se perdem quando a
> máquina é reiniciada ou reinstalada. Isolar pela rede (EDR) preserva a memória; desligar da tomada não.
{: .prompt-warning }

### 4. Pós-incidente

Reunião de **lições aprendidas** em até duas semanas, sem caça a culpados:

- O que aconteceu, quando percebemos e por que não antes?
- O que funcionou e o que atrapalhou?
- Que detecções, logs, controles e processos mudam a partir de agora? Cada item com **responsável e prazo**.

## O que mudou na revisão 3 (2025)

Em 2025 o NIST publicou a **SP 800-61 rev. 3**, que alinha a resposta a incidentes ao **CSF 2.0**. A ideia
central: resposta a incidentes não é só a "fase de resposta", mas parte de toda a gestão de risco.

| Função do CSF 2.0 | Papel na resposta a incidentes |
|---|---|
| **Governar** | Políticas, papéis, apetite a risco |
| **Identificar** | Inventário, avaliação de risco, **melhoria contínua** (lições aprendidas entram aqui) |
| **Proteger** | Controles que reduzem a chance e o impacto |
| **Detectar** | Monitoramento e análise de eventos |
| **Responder** | Gestão, análise, comunicação e mitigação do incidente |
| **Recuperar** | Restauração e comunicação da recuperação |

Na prática, as atividades continuam as mesmas. Muda a forma de organizar e o destaque para preparação e melhoria contínua.

## Obrigações no Brasil

Incidentes com **dados pessoais** que possam gerar risco ou dano relevante aos titulares precisam ser
comunicados à **ANPD** e aos titulares, em prazo curto definido pela própria ANPD. Por isso o jurídico e o
encarregado (DPO) entram cedo no processo, e não só no final. Veja também o post sobre [LGPD](/posts/lgpd-termo-confidencialidade/).

## Erros que mais atrapalham

- Reinstalar a máquina antes de coletar evidências.
- Avisar o atacante sem querer: trocar só a senha da conta comprometida enquanto ele ainda tem outras portas abertas.
- Conter uma máquina e esquecer das outras com o mesmo IOC.
- Não registrar horários e ações: depois ninguém lembra o que foi feito.
- Comunicar por e-mail corporativo quando o e-mail pode estar comprometido. Tenha um canal alternativo.

## Teste seu conhecimento

1. Por que isolar a máquina pelo EDR costuma ser melhor que desligá-la?
2. Em que fase entra a troca das credenciais usadas pelo atacante?
3. Qual a principal mudança de enfoque da revisão 3 do NIST SP 800-61?

<details markdown="1">
<summary>Respostas</summary>

1. Porque mantém a memória RAM (processos, conexões, chaves) disponível para coleta e análise.
2. Na erradicação, com cuidado para trocar **todas** ao mesmo tempo e não alertar o atacante antes da hora.
3. Integrar a resposta a incidentes à gestão de risco do CSF 2.0, dando peso à preparação e à melhoria contínua.

</details>

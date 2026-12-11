---
title: "Playbooks de resposta: como escrever e um modelo para phishing"
icone: clipboard-list
date: 2026-12-11 11:00:00 -0300
categories: [Blue Team, N1]
tags: [blue team, playbook, resposta a incidentes, phishing, soar]
description: "O que é um playbook de resposta, a estrutura que funciona na prática, pontos de decisão e um playbook completo de phishing pronto para adaptar."
image:
  path: /assets/img/posts/playbooks-de-resposta.webp
  alt: "Capa: Playbooks de resposta: como escrever e um modelo para phishing"
---

Um **playbook** é o roteiro de resposta para um tipo de incidente: o que verificar, em que ordem, quem decide e
quando escalar. Ele faz o turno da madrugada responder do mesmo jeito que o analista mais experiente, e é a base
para automatizar com SOAR.

## Playbook, runbook e procedimento

- **Playbook:** o fluxo completo para um tipo de incidente (phishing, ransomware, conta comprometida), com decisões.
- **Runbook:** a receita técnica de uma tarefa ("como isolar uma máquina no EDR", "como revogar sessões no Entra ID").
- O playbook chama runbooks.

## Estrutura que funciona

| Seção | Conteúdo |
|---|---|
| **Gatilho** | Que alertas ou relatos iniciam este playbook |
| **Severidade inicial** | Como classificar e quem acionar em cada nível |
| **Coleta** | Que dados reunir logo no início |
| **Análise** | Perguntas a responder, com consultas prontas |
| **Decisões** | "Se X, então Y" explícitos |
| **Contenção / erradicação / recuperação** | Ações, com o runbook de cada uma |
| **Comunicação** | Quem avisar, quando e por qual canal |
| **Encerramento** | Critérios para fechar, o que documentar, que melhoria abrir |

Boas práticas: fluxos curtos, verbos no imperativo, consultas copiáveis, **responsável por decisão** (o N1 pode
isolar uma estação sozinho? E um servidor?), versão e data de revisão.

## Modelo: e-mail de phishing

**Gatilho:** usuário reportou pelo botão "reportar phishing", alerta do gateway de e-mail ou clique detectado no proxy.

**1. Coleta (até 15 min)**

- Pegue o e-mail original **com cabeçalhos** (`.eml`/`.msg`), não um encaminhamento.
- Anote: remetente, `Return-Path`, assunto, horário, `Message-ID`, links, anexos (hash).
- Descubra **quem mais recebeu** (busca no gateway pelo remetente, assunto ou `Message-ID`).

**2. Análise**

- Cabeçalhos: SPF, DKIM e DMARC passaram? O domínio é parecido com um legítimo? Foi registrado há pouco tempo?
- Links: reputação (URLscan, VirusTotal), sem abrir no seu navegador.
- Anexo: hash e, se necessário, sandbox (veja [análise de malware básica](/posts/analise-de-malware-basica/)).
- **Alguém interagiu?** Procure no proxy acessos à URL e, no EDR, execuções vindas do anexo.

**3. Decisões**

```text
E-mail malicioso?
 ├─ Não ─> responder ao usuário (obrigado!), fechar como FP, ajustar o filtro se for o caso
 └─ Sim ─> remover de TODAS as caixas + bloquear remetente/domínio/URL/hash
           ├─ Alguém clicou no link de credencial?
           │     └─ Sim ─> trocar senha + REVOGAR SESSÕES + checar MFA cadastrado, regras de caixa e logins recentes
           ├─ Alguém abriu o anexo?
           │     └─ Sim ─> isolar a máquina no EDR + abrir incidente (playbook de malware)
           └─ Era alvo de VIP, financeiro ou pedido de pagamento?
                 └─ Sim ─> severidade alta + avisar o financeiro + verificar transferências
```

**4. Comunicação**

- Responda ao usuário que reportou: reforço positivo aumenta os relatos.
- Se houve campanha grande, aviso geral curto com print do e-mail falso.
- Se houve acesso a dados pessoais, acione o DPO (ver o post de [resposta a incidentes](/posts/resposta-a-incidentes/)).

**5. Encerramento**

- IOCs registrados (e compartilhados com o MISP/feed interno, se houver).
- Linha do tempo e decisões no ticket.
- Melhoria: regra nova, ajuste no filtro, treinamento direcionado.

## Do playbook à automação

Os passos repetitivos (extrair IOCs do e-mail, consultar reputação, buscar destinatários, remover mensagens)
são os primeiros candidatos a automação com **SOAR** ou scripts. A decisão humana fica para o que exige
julgamento. Veja o post sobre [SOAR e integrações](/posts/soar-e-integracoes/).

## Teste seu conhecimento

1. Qual a diferença entre playbook e runbook?
2. Um usuário clicou num link de phishing e digitou a senha. Por que trocar a senha não basta?
3. Por que responder ao usuário que reportou o phishing?

<details markdown="1">
<summary>Respostas</summary>

1. O playbook é o fluxo de resposta a um tipo de incidente, com decisões; o runbook é a receita técnica de uma tarefa específica.
2. Porque o atacante pode ter roubado o cookie de sessão ou cadastrado um MFA próprio. É preciso revogar sessões e revisar métodos de MFA e regras da caixa de correio.
3. Para incentivar novos relatos: o usuário é um sensor do SOC.

</details>

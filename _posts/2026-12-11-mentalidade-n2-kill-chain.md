---
title: "Mentalidade do N2: Cyber Kill Chain e ATT&CK lado a lado"
icone: chess-knight
date: 2026-12-10 16:00:00 -0300
categories: [Blue Team, N2]
tags: [blue team, kill chain, mitre att&ck, investigação]
description: "O que muda do N1 para o N2, as 7 fases da Cyber Kill Chain com onde o defensor quebra cada uma, e como combinar o modelo com o ATT&CK numa investigação."
image:
  path: /assets/img/posts/mentalidade-n2-kill-chain.webp
  alt: "Capa: Mentalidade do N2: Cyber Kill Chain e ATT&CK lado a lado"
---

No N1 o trabalho gira em torno do **alerta**: ele chega, você faz a triagem e decide se é verdadeiro. No N2 a
pergunta muda para **"e o que mais?"**. Um alerta verdadeiro raramente é o ataque inteiro. Normalmente é a única
parte que fez barulho. O analista N2 reconstrói a história completa, descobre até onde o atacante chegou e
transforma o que aprendeu em detecções novas.

## O que muda do N1 para o N2

| | N1 | N2 |
|---|---|---|
| Ponto de partida | Alerta do SIEM/EDR | Alerta escalado, hipótese ou relatório de inteligência |
| Pergunta principal | "É verdadeiro?" | "Até onde foi? O que mais foi afetado?" |
| Horizonte de tempo | Minutos ao redor do evento | Dias ou semanas antes e depois |
| Fontes | A do alerta | Endpoint, rede, identidade, nuvem, correlacionadas |
| Entrega | Ticket classificado | Linha do tempo, escopo, causa raiz e regra nova |

Três hábitos resumem a mentalidade:

1. **Assuma o comprometimento.** Comece pela hipótese de que o atacante já está dentro e procure as provas
   de que ele *não* está, e não o contrário.
2. **Pense em fases.** Cada evidência pertence a uma etapa do ataque. Se você achou o C2, o acesso inicial
   aconteceu antes e a ação no objetivo pode vir depois.
3. **Pivote.** Cada achado (host, usuário, hash, IP) é uma chave para a próxima busca. "Este usuário logou em
   que outras máquinas?" "Este hash existe em mais algum lugar?"

## Cyber Kill Chain: as 7 fases

Criada pela Lockheed Martin em 2011, a Kill Chain descreve um ataque como uma sequência. A ideia central para a
defesa é que **quebrar qualquer elo interrompe a cadeia**, e quanto mais cedo, menor o estrago.

| Fase | O que o atacante faz | Onde o defensor quebra | Evidência típica |
|---|---|---|---|
| 1. Reconhecimento | Coleta e-mails, subdomínios, tecnologias, funcionários | Reduzir exposição, monitorar varreduras | Logs de WAF/firewall, picos de 404 |
| 2. Armamento (*weaponization*) | Monta o artefato: documento com macro, exploit + payload | Fora do seu ambiente: a defesa é inteligência | Relatórios de CTI |
| 3. Entrega | E-mail, link, USB, exploração de serviço exposto | Filtro de e-mail, proxy, bloqueio de mídia | Logs do gateway de e-mail, proxy |
| 4. Exploração | O código roda: macro, falha no navegador ou serviço | Patch, ASR, *hardening* | `WINWORD.EXE` abrindo `powershell.exe` |
| 5. Instalação | Garante persistência | EDR, controle de aplicação | Serviço novo (7045), tarefa (4698), chave Run |
| 6. Comando e controle | Abre canal com o servidor do atacante | Proxy, DNS, firewall de saída | Beaconing, domínio recém-registrado |
| 7. Ações no objetivo | Rouba, cifra ou destrói dados, move-se lateralmente | Segmentação, DLP, backup | Compactação de arquivos, upload grande, `vssadmin` |

> Muitos materiais traduzem a fase 2 como "armazenamento". O termo original é *weaponization*: transformar um
> exploit em arma entregável. Por isso, **armamento**.
{: .prompt-info }

### Limites do modelo

A Kill Chain nasceu pensando em intrusões com malware e é **linear**. Ataques modernos nem sempre seguem essa
ordem: um atacante que usa credenciais vazadas numa VPN pula direto da entrega para a ação, sem "instalar" nada.
A **Unified Kill Chain**, de Paul Pols, amplia o modelo para 18 fases, agrupadas em entrar (*in*), espalhar-se
(*through*) e agir (*out*), e acomoda melhor o movimento lateral.

## ATT&CK: o detalhe que falta à Kill Chain

O [MITRE ATT&CK](/posts/mitre-attack/), visto no N1, não é sequencial: é um catálogo de **táticas** (objetivos) e
**técnicas** (métodos). A Kill Chain diz *em que fase* o ataque está. O ATT&CK diz *exatamente como* o atacante
agiu e *que dado* você precisa para ver isso.

| Aspecto | Cyber Kill Chain | MITRE ATT&CK |
|---|---|---|
| Formato | 7 fases em sequência | Matriz de táticas × centenas de técnicas |
| Granularidade | Visão geral | Muito detalhado (subtécnicas, procedimentos) |
| Melhor uso | Explicar o ataque, achar o ponto de corte | Detecção, hunting, cobertura de regras |
| Depois do acesso | Pouco detalhado | Rico: descoberta, credenciais, movimento lateral |

Na prática você usa os dois: a Kill Chain para **contar a história** (relatório, comunicação com gestores) e o
ATT&CK para **trabalhar** (buscas, regras, mapa de cobertura).

## Exemplo: o mesmo incidente nos dois modelos

Um usuário abre uma fatura falsa e, dois dias depois, o servidor de arquivos é cifrado.

| Kill Chain | O que aconteceu | ATT&CK |
|---|---|---|
| Entrega | E-mail com anexo `.docm` | T1566.001 Spearphishing Attachment |
| Exploração | Usuário habilita macros | T1204.002 User Execution: Malicious File |
| Instalação | Macro baixa DLL e cria tarefa agendada | T1105 Ingress Tool Transfer, T1053.005 Scheduled Task |
| C2 | DLL chama um domínio a cada 60 s | T1071.001 Web Protocols |
| Ações no objetivo | Dump do LSASS, RDP ao servidor, `vssadmin delete shadows`, cifragem | T1003.001, T1021.001, T1490, T1486 |

Repare no valor da visão por fases: o alerta que disparou foi o da **cifragem**, o último elo. A investigação N2
volta a cadeia inteira e encontra quatro pontos onde o ataque poderia ter sido cortado antes. Cada um deles vira
uma melhoria: regra para macro abrindo processo, alerta de acesso ao LSASS, bloqueio de domínios recém-criados.

## Como aplicar no dia a dia

- Ao receber um alerta, escreva **em que fase ele está** e liste as fases anteriores que você ainda não
  encontrou. Essa lista é o seu plano de investigação.
- Monte a linha do tempo com colunas fixas: horário (UTC), host, usuário, evento, fase, técnica ATT&CK.
- No relatório final, mostre em quais fases você **detectou** e em quais só **descobriu depois**. É a forma mais
  clara de justificar investimento em detecção.

## Teste seu conhecimento

1. O alerta é de beaconing para um domínio desconhecido. Que fases da Kill Chain já aconteceram e ainda não
   foram encontradas?
2. Por que a Kill Chain clássica descreve mal um ataque que usa uma credencial vazada de VPN?
3. Para que serve cada modelo num relatório de incidente?

<details markdown="1">
<summary>Respostas</summary>

1. Beaconing é a fase de C2 (6). Antes dela vieram entrega, exploração e instalação. É preciso descobrir como o
   artefato chegou, como rodou e como persiste, e ainda checar se já houve ações no objetivo.
2. Porque não há armamento, exploração nem instalação: o atacante entra como um usuário legítimo e age direto. A
   Unified Kill Chain e o ATT&CK (T1078 Valid Accounts, T1133 External Remote Services) representam isso melhor.
3. A Kill Chain organiza a narrativa e mostra onde a cadeia podia ser quebrada. O ATT&CK detalha as técnicas, as
   fontes de dados e as lacunas de detecção.

</details>

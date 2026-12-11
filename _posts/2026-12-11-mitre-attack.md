---
title: "MITRE ATT&CK: táticas, técnicas e como usar na defesa"
icone: table-cells
date: 2026-12-11 09:10:00 -0300
categories: [Blue Team, N1]
tags: [blue team, mitre att&ck, ttp, detecção]
description: "Como o ATT&CK é organizado, as táticas atuais, como ler uma técnica e como usar a matriz para medir a cobertura de detecção."
image:
  path: /assets/img/posts/mitre-attack.webp
  alt: "Capa: MITRE ATT&CK: táticas, técnicas e como usar na defesa"
---

O **MITRE ATT&CK** é uma base pública de como atacantes reais operam, organizada em **táticas** (o objetivo) e
**técnicas** (o jeito de atingir o objetivo). Virou a língua comum entre Red Team, Blue Team, fornecedores e
relatórios de inteligência: quando alguém diz "T1059.001", todo mundo sabe que é PowerShell.

## Estrutura

- **Tática:** o *porquê*: "ganhar persistência".
- **Técnica:** o *como*: "tarefa agendada" (T1053).
- **Subtécnica:** a variação: "tarefa agendada no Windows" (T1053.005).
- **Procedimento:** a implementação concreta de um grupo ou malware: "o grupo X cria a tarefa `\GoogleUpdate` com `schtasks`".

Juntos formam os **TTPs** (táticas, técnicas e procedimentos).

## Táticas da matriz Enterprise

| Tática | Objetivo do atacante | Exemplo de técnica |
|---|---|---|
| Reconnaissance | Coletar informações sobre o alvo | Varredura ativa (T1595) |
| Resource Development | Preparar infraestrutura e ferramentas | Registrar domínios |
| Initial Access | Entrar | Phishing com anexo (T1566.001), explorar aplicação exposta (T1190) |
| Execution | Rodar código | PowerShell (T1059.001), WMI (T1047) |
| Persistence | Continuar lá após reinício | Chaves Run (T1547.001), tarefa agendada (T1053.005) |
| Privilege Escalation | Ganhar mais privilégio | Explorar falha local (T1068) |
| **Stealth** | Não ser visto | Ofuscação (T1027), disfarce de nome (T1036) |
| **Defense Impairment** | Enfraquecer as defesas | Apagar logs, desligar ferramentas de segurança (T1685) |
| Credential Access | Roubar credenciais | Dump do LSASS (T1003.001), Kerberoasting (T1558.003) |
| Discovery | Conhecer o ambiente | Descoberta de contas (T1087) |
| Lateral Movement | Ir para outras máquinas | SMB/admin shares (T1021.002), pass-the-hash (T1550.002) |
| Collection | Juntar o que interessa | Dados de compartilhamentos |
| Command and Control | Controlar remotamente | Protocolos web (T1071.001), DNS (T1071.004) |
| Exfiltration | Tirar os dados | Exfiltração para serviço web (T1567) |
| Impact | Causar o dano | Ransomware (T1486), apagar cópias de sombra (T1490) |

> Nas versões mais recentes do ATT&CK, a antiga tática **Defense Evasion** foi dividida em **Stealth** e
> **Defense Impairment**, e algumas técnicas mudaram de número (por exemplo, limpar logs do Windows passou de
> T1070.001 para T1685.005). Muitas ferramentas e materiais ainda usam a numeração antiga; confira sempre em
> [attack.mitre.org](https://attack.mitre.org/).
{: .prompt-info }

## Lendo a página de uma técnica

Cada técnica traz: descrição, **procedimentos** de grupos reais, **mitigações** e a seção **Detection**, com as
**fontes de dados** necessárias (por exemplo: "Process Creation", "Command Execution"). Essa última seção é a mais
útil para o Blue Team: diz o que você precisa coletar para ter chance de detectar.

## Como o Blue Team usa o ATT&CK

1. **Mapear a cobertura.** Para cada regra do SIEM/EDR, anote a técnica que ela detecta. Pinte a matriz no
   [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/): verde (detecta e testado), amarelo
   (detecta, não testado), vermelho (sem detecção).
2. **Priorizar.** Cruze com as técnicas dos grupos que atacam o seu setor. As lacunas que eles usam vêm primeiro.
3. **Investigar.** Classifique cada achado de um incidente por tática. Isso mostra em que fase o atacante está e
   o que ele provavelmente fará a seguir.
4. **Testar.** Ferramentas como **Atomic Red Team** e **MITRE Caldera** executam técnicas específicas em
   laboratório para validar a detecção. Todas as regras da aba [Detecção](/deteccao/) indicam a técnica e trazem
   um teste.

Exemplo de busca para a técnica T1218.005 (mshta executando conteúdo remoto):

```text
index=sysmon EventCode=1 Image="*\\mshta.exe" (CommandLine="*http*" OR CommandLine="*javascript:*")
```

## Outras matrizes e projetos relacionados

- ATT&CK **Mobile** e **ICS** (sistemas industriais).
- **MITRE D3FEND:** o lado da defesa, um catálogo de contramedidas ligado ao ATT&CK.
- **MITRE ATLAS:** ataques a sistemas de inteligência artificial.

## Teste seu conhecimento

1. Qual a diferença entre tática e técnica?
2. Um alerta mostra `vssadmin delete shadows /all /quiet`. Qual tática isso indica?
3. Como usar o ATT&CK para decidir quais regras criar primeiro?

<details markdown="1">
<summary>Respostas</summary>

1. A tática é o objetivo (o porquê); a técnica é o método (o como).
2. Impact, técnica T1490 (Inhibit System Recovery), muito comum logo antes de um ransomware cifrar os arquivos.
3. Mapeando a cobertura atual e priorizando as técnicas sem detecção que são usadas pelos grupos que atacam o seu setor.

</details>

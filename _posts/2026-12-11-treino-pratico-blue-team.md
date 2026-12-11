---
title: "Treino prático do Blue Team: plataformas, método e portfólio"
icone: flag-checkered
date: 2026-12-10 17:30:00 -0300
categories: [Blue Team, N2]
tags: [blue team, ctf, cyberdefenders, tryhackme, laboratório, carreira]
description: "Onde treinar investigação com dados reais (CyberDefenders, TryHackMe, LetsDefend, BTLO, Sherlocks, BOTS), um método para resolver qualquer desafio de logs e como transformar o treino em portfólio."
image:
  path: /assets/img/posts/treino-pratico-blue-team.webp
  alt: "Capa: Treino prático do Blue Team: plataformas, método e portfólio"
---

Ler sobre Sysmon, hunting e CTI ajuda, mas o que forma um analista N2 é **investigar muitos casos**. Como
incidentes reais não chegam na hora em que você quer estudar, existem plataformas com laboratórios e desafios
montados a partir de ataques reais: logs, capturas de rede, imagens de disco e de memória, com perguntas para
guiar a investigação.

## Onde treinar

| Plataforma | Formato | Bom para | Custo |
|---|---|---|---|
| [CyberDefenders](https://cyberdefenders.org/) | Desafios com arquivos (PCAP, logs, imagens) e perguntas | Análise de logs, rede, forense, Splunk/Elastic | Muitos gratuitos |
| [TryHackMe](https://tryhackme.com/) | Salas guiadas no navegador; trilhas *SOC Level 1* e *SOC Level 2* | Quem está começando no N2 | Parte gratuita, assinatura barata |
| [LetsDefend](https://letsdefend.io/) | Simula a fila de alertas de um SOC, com SIEM e EDR | Triagem e escalonamento | Parte gratuita |
| [Blue Team Labs Online](https://blueteamlabs.online/) | Investigações e desafios | Forense, phishing, CTI | Parte gratuita |
| [Hack The Box Sherlocks](https://www.hackthebox.com/) | Cenários de DFIR com artefatos | Forense de disco e memória, logs | Parte gratuita |
| [Splunk BOTS](https://github.com/splunk/botsv3) | Conjuntos de dados de ataques reais (v1, v2, v3) | Praticar SPL com volume real | Gratuito |
| [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) | PCAPs de infecções reais com exercícios | Wireshark, Zeek, Suricata | Gratuito |

Para **criar** os seus dados, monte um laboratório com uma VM Windows (com Sysmon), uma Linux, um
[Security Onion](/posts/laboratorio-soc-security-onion/) ou um Wazuh e execute testes do **Atomic Red Team**.
Assim você vê o ataque e a detecção ao mesmo tempo.

```powershell
# Atomic Red Team em uma VM de laboratório (nunca em produção)
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
Invoke-AtomicTest T1053.005 -ShowDetailsBrief   # o que o teste faz
Invoke-AtomicTest T1053.005 -TestNumbers 1      # executa
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```

## Um método para qualquer desafio de logs

Desafios de investigação recompensam método, não sorte. O mesmo roteiro serve para um CTF e para um incidente
real.

1. **Leia o cenário inteiro e todas as perguntas antes de começar.** As perguntas mostram a história que você
   precisa reconstruir.
2. **Faça o inventário dos dados.** Quais fontes existem, de quais máquinas, em que período e em que fuso
   horário? Converta tudo para UTC.
3. **Ache uma âncora.** Um evento certamente malicioso: o alerta, o arquivo citado no cenário, um IP conhecido.
4. **Expanda no tempo.** Olhe o que aconteceu antes e depois da âncora no mesmo host e com o mesmo usuário.
5. **Pivote.** Cada novo achado (hash, IP, conta, processo) vira uma busca nas outras fontes.
6. **Monte a linha do tempo** em uma planilha: horário UTC, host, usuário, fonte, evento, técnica ATT&CK.
7. **Responda às perguntas a partir da linha do tempo**, e não o contrário.

Comandos que resolvem metade dos desafios com arquivos de log:

```bash
# os campos mais frequentes e os mais raros de uma coluna
cut -d' ' -f1 access.log | sort | uniq -c | sort -rn | head
cut -d' ' -f1 access.log | sort | uniq -c | sort -n  | head

# eventos do Windows (EVTX) em JSON, para filtrar com jq
evtx_dump -o jsonl Security.evtx > security.jsonl
jq -c 'select(.Event.System.EventID==4624) | .Event.EventData | {TargetUserName, IpAddress, LogonType}' security.jsonl | sort | uniq -c | sort -rn | head

# regras Sigma direto nos EVTX, sem SIEM
chainsaw hunt ./evtx/ -s sigma/rules/ --mapping mappings/sigma-event-logs-all.yml
```

> **Chainsaw** e **Hayabusa** aplicam regras Sigma diretamente em arquivos EVTX. São ótimos para desafios e para
> uma primeira olhada rápida em um incidente real, antes de os logs chegarem ao SIEM.
{: .prompt-tip }

## Plano de 8 semanas para o N2

| Semana | Foco | Prática |
|---|---|---|
| 1 | Logs do Windows e Sysmon | Desafios de análise de logs; instalar Sysmon no laboratório |
| 2 | Splunk ou Elastic | BOTS v1 ou desafios com SIEM |
| 3 | Rede | Dois exercícios do malware-traffic-analysis com Wireshark e Zeek |
| 4 | Phishing e e-mail | Análise de cabeçalhos e anexos |
| 5 | Hunting | Três caçadas da aula de [hunting por comportamento](/posts/hunting-por-comportamento/) no seu laboratório |
| 6 | Detecção | Escrever três regras Sigma e testar com Atomic Red Team |
| 7 | CTI | Ler um relatório público e transformar em hipóteses e regras |
| 8 | Caso completo | Um desafio longo, do início ao relatório |

Constância vale mais que maratona: uma hora por dia rende mais que um fim de semana inteiro por mês.

## Do treino ao portfólio

Recrutadores de SOC gostam de ver **como você pensa**. Algumas formas de mostrar isso:

- **Writeups** de desafios já aposentados ou que a plataforma permite publicar. Nunca publique respostas de
  desafios ativos: além de ir contra as regras das plataformas, isso não mostra nada sobre você.
- **Repositório de detecção**: suas regras Sigma com o teste usado para validar cada uma.
- **Relatórios** no formato da aula de [MISP e relatório](/posts/misp-e-relatorio-de-inteligencia/), feitos a
  partir dos desafios.
- **Posts** explicando um conceito com as suas palavras. Ensinar é a melhor forma de descobrir o que você ainda
  não entendeu.

Um bom writeup mostra o raciocínio, não só a resposta: qual era a pergunta, que dado você consultou, qual busca
usou, o que encontrou e por que concluiu aquilo.

## Teste seu conhecimento

1. Por que converter todos os horários para UTC antes de montar a linha do tempo?
2. O que é uma "âncora" em uma investigação e por que começar por ela?
3. Qual a vantagem de executar Atomic Red Team no seu próprio laboratório em vez de só resolver desafios prontos?

<details markdown="1">
<summary>Respostas</summary>

1. Porque as fontes registram em fusos diferentes (o Windows em UTC, alguns firewalls no horário local, a nuvem
   em UTC). Misturar fusos inverte a ordem dos eventos e leva a conclusões erradas.
2. É um evento que com certeza faz parte do ataque. A partir dele você expande no tempo e pivota com segurança,
   em vez de procurar sem direção em milhões de eventos.
3. Você vê o ataque e a telemetria que ele gera ao mesmo tempo, e consegue escrever e testar a sua própria
   detecção, ajustando até ela disparar.

</details>

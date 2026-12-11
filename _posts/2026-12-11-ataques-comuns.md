---
title: "Ataques comuns: phishing, malware, força bruta e man-in-the-middle"
icone: bug
date: 2026-12-10 12:10:00 -0300
categories: [Blue Team, N1]
tags: [blue team, phishing, malware, ransomware, força bruta, mitm]
description: "Como funcionam os ataques que mais aparecem num SOC, que rastros deixam nos logs e quais controles reduzem cada um."
image:
  path: /assets/img/posts/ataques-comuns.webp
  alt: "Capa: Ataques comuns: phishing, malware, força bruta e man-in-the-middle"
---

Você só reconhece o que conhece. Este post percorre os ataques que mais aparecem na fila de um SOC e, para cada
um, mostra **como funciona**, **que rastro deixa** e **o que reduz o risco**.

## Phishing

Mensagem falsa que leva a vítima a entregar credenciais, abrir um anexo ou aprovar algo. Continua sendo o
principal vetor de entrada.

**Variantes:** *spear phishing* (direcionado a uma pessoa), *BEC* (fraude de e-mail corporativo, geralmente
pedindo pagamento), *smishing* (SMS), *vishing* (ligação), *quishing* (QR code), *consent phishing* (pede
permissão para um app OAuth malicioso).

**Rastros:**
- Cabeçalhos do e-mail: `Return-Path` diferente do `From`, `SPF=fail`, `DKIM=fail`, `DMARC=fail`.
- Domínio parecido com o real (`micros0ft-login.com`), registrado há poucos dias.
- Clique registrado no proxy logo depois da entrega, e logon na nuvem de um IP estranho em seguida.
- Na estação: `outlook.exe` ou `winword.exe` criando `powershell.exe`, `wscript.exe` ou `mshta.exe`.

**Controles:** SPF, DKIM e DMARC com política `reject`; sandbox de anexos; reescrita e checagem de links;
bloqueio de macros vindas da internet; MFA resistente a phishing; e um botão "reportar phishing" que o
usuário realmente use.

## Malware

| Tipo | O que faz |
|---|---|
| **Ransomware** | Cifra arquivos e, hoje quase sempre, **rouba os dados antes** (dupla extorsão) |
| **Infostealer** | Rouba senhas e cookies do navegador, carteiras e tokens; vende em mercados |
| **Trojan / RAT** | Disfarçado de programa legítimo; dá controle remoto ao atacante |
| **Loader / dropper** | Primeira etapa: baixa e executa o malware principal |
| **Worm** | Se espalha sozinho pela rede |
| **Rootkit** | Esconde a presença no sistema |
| **Minerador** | Usa CPU/GPU da vítima para minerar criptomoedas |

**Rastros:** processo executando de `%TEMP%`, `%APPDATA%` ou `/tmp`; binário sem assinatura com nome de processo
do sistema (`svch0st.exe`); persistência nova (tarefa, serviço, chave `Run`, cron); conexões regulares para um
mesmo destino (*beaconing*); alto uso de disco com renomeação em massa (ransomware).

**Controles:** EDR com bloqueio comportamental; controle de aplicações (AppLocker/WDAC); usuários sem
privilégio de administrador; patches; **backup offline e testado**.

## Força bruta e variações

| Técnica | Como funciona | Rastro típico |
|---|---|---|
| Força bruta | Muitas senhas, **uma** conta | Muitos 4625/`Failed password` para o mesmo usuário; bloqueio (4740) |
| **Password spray** | **Uma** senha comum, **muitas** contas | Falhas espalhadas entre usuários, a partir de um IP |
| **Credential stuffing** | Pares usuário/senha vazados de outros sites | Logins bem-sucedidos de IPs de proxy ou VPS, user-agents automatizados |
| Ataque offline | Quebra de hashes roubados (Hashcat) | Nenhum log de logon: o rastro está no roubo do hash |

**Controles:** MFA; bloqueio progressivo de conta; lista de senhas proibidas; bloqueio por reputação e
geolocalização na VPN/OWA; tirar RDP e SSH da exposição direta à internet. Veja as regras de
[password spray](/deteccao/win-password-spray/) e de [SSH](/deteccao/linux-ssh-sucesso-apos-falhas/).

## Man-in-the-middle (MITM)

O atacante se coloca entre a vítima e o destino para ler ou alterar o tráfego.

| Técnica | Camada | Rastro |
|---|---|---|
| **ARP spoofing** | 2 | Um IP associado a dois MACs; o gateway "muda de MAC" |
| **DHCP falso** | 2/3 | Servidor DHCP não autorizado (veja a [regra](/deteccao/dhcp-servidor-nao-autorizado/)) |
| **LLMNR/NBT-NS poisoning** (Responder) | 7 | Respostas LLMNR de uma estação comum; captura de hashes NTLMv2 |
| DNS spoofing | 7 | Respostas com IP diferente do esperado |
| Rogue access point / evil twin | 1/2 | SSID da empresa transmitido por um AP desconhecido |
| SSL stripping | 7 | Usuário acessando por HTTP um site que deveria ser HTTPS |

**Controles:** *Dynamic ARP Inspection* e *DHCP snooping* nos switches; **desabilitar LLMNR e NBT-NS** por GPO
(é um dos ganhos mais rápidos num AD); HSTS nos sites; 802.1X na rede; Wi-Fi corporativo com WPA3-Enterprise.

## Uma matriz para o seu ambiente

Um exercício útil é montar uma tabela com os vetores mais prováveis do seu ambiente:

| Vetor | Ataque | Controle existente | Detecção existente | Lacuna |
|---|---|---|---|---|
| E-mail | Phishing de credencial | DMARC `quarantine` | Alerta de login de país novo | Sem FIDO2 para admins |
| VPN | Password spray | Bloqueio após 10 erros | — | Criar regra de spray |
| Rede interna | LLMNR poisoning | — | — | Desabilitar LLMNR |

As **lacunas** viram o seu plano de trabalho.

## Teste seu conhecimento

1. Qual a diferença entre força bruta e password spray, e por que o bloqueio de conta não para o spray?
2. Que evento na estação é um forte indício de anexo malicioso aberto?
3. Qual configuração simples de GPO impede o ataque com o Responder?

<details markdown="1">
<summary>Respostas</summary>

1. A força bruta testa muitas senhas em uma conta; o spray testa poucas senhas em muitas contas. Como cada conta
   recebe poucas tentativas, nenhuma chega ao limite de bloqueio.
2. Um programa do Office (ou o leitor de PDF) criando processos como `powershell.exe`, `cmd.exe`, `wscript.exe` ou `mshta.exe`.
3. Desabilitar LLMNR (*Turn off multicast name resolution*) e o NBT-NS nas interfaces.

</details>

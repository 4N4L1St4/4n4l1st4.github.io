---
title: "TCP e UDP: portas, three-way handshake e flags"
icone: handshake
date: 2026-12-10 08:30:00 -0300
categories: [Fundamentos, Redes]
tags: [fundamentos, redes, tcp, udp, wireshark]
description: "A camada de transporte na prática: diferenças entre TCP e UDP, como uma conexão nasce e morre e como reconhecer scans e floods."
image:
  path: /assets/img/posts/tcp-udp-handshake.webp
  alt: "Capa: TCP e UDP: portas, three-way handshake e flags"
---

O IP leva o pacote até a máquina certa. A **camada de transporte** leva até o **programa** certo dentro dela,
usando **portas**. Existem dois protocolos principais aqui: **TCP** e **UDP**.

## Portas

Uma conexão é identificada por cinco informações, a chamada **5-tupla**:

```text
protocolo, IP de origem, porta de origem, IP de destino, porta de destino
TCP        10.0.0.5      51544            93.184.216.34  443
```

| Faixa | Nome | Uso |
|---|---|---|
| 0–1023 | Bem conhecidas | Serviços padrão (exigem privilégio para escutar) |
| 1024–49151 | Registradas | Aplicações (ex.: 3306 MySQL, 3389 RDP) |
| 49152–65535 | Dinâmicas | Porta de origem temporária do cliente |

Portas que aparecem o tempo todo em investigações:

| Porta | Serviço | | Porta | Serviço |
|---|---|---|---|---|
| 22/tcp | SSH | | 445/tcp | SMB |
| 25/tcp | SMTP | | 389, 636/tcp | LDAP, LDAPS |
| 53/udp e tcp | DNS | | 88/tcp e udp | Kerberos |
| 67, 68/udp | DHCP | | 1433/tcp | SQL Server |
| 80/tcp | HTTP | | 3389/tcp | RDP |
| 123/udp | NTP | | 5985, 5986/tcp | WinRM |
| 443/tcp | HTTPS | | 514/udp | Syslog |

## TCP: confiável e orientado à conexão

O TCP garante que os dados chegam **completos, sem erro e em ordem**. Para isso ele usa:

- **números de sequência** (SEQ) para ordenar os bytes;
- **confirmações** (ACK) do que chegou;
- **retransmissão** do que se perdeu;
- **controle de fluxo** (janela) para não afogar o receptor.

Usado por: HTTP/HTTPS, SSH, SMB, RDP, SMTP, bancos de dados.

### Flags TCP

| Flag | Significado |
|---|---|
| `SYN` | Quero abrir uma conexão |
| `ACK` | Confirmo o que recebi |
| `FIN` | Terminei de enviar; encerramento educado |
| `RST` | Encerra na hora / porta fechada |
| `PSH` | Entregue logo para a aplicação |
| `URG` | Dados urgentes (raro) |

### Three-way handshake

```text
Cliente                         Servidor
   | ---- SYN (seq=1000) --------> |
   | <--- SYN-ACK (seq=5000,       |
   |              ack=1001) ------ |
   | ---- ACK (ack=5001) --------> |
   |  conexão estabelecida         |
```

O ACK vale sempre **o número recebido + 1**: é a forma de dizer "recebi até aqui, mande o próximo".

O encerramento normal usa `FIN` → `ACK` dos dois lados. Um `RST` encerra na hora.

## UDP: simples e rápido

O UDP **não abre conexão**, não confirma entrega e não reordena. Envia e esquece. Em troca, tem cabeçalho
pequeno e latência baixa.

Usado por: DNS, DHCP, NTP, Syslog, SNMP, VoIP, streaming, jogos e QUIC (base do HTTP/3).

## Comparativo

| | TCP | UDP |
|---|---|---|
| Conexão | Sim (handshake) | Não |
| Garantia de entrega e ordem | Sim | Não |
| Cabeçalho | 20–60 bytes | 8 bytes |
| Velocidade | Menor | Maior |
| Falsificar o IP de origem | Difícil (precisa completar o handshake) | Fácil |

Esse último ponto explica por que **ataques de amplificação** (DNS, NTP, Memcached) usam UDP: o atacante
falsifica o IP da vítima, e as respostas, muito maiores que as perguntas, vão todas para ela.

## O que procurar no tráfego

| Padrão | O que pode ser |
|---|---|
| Muitos `SYN` sem o `ACK` final, de várias origens | SYN flood (DoS) |
| Um IP enviando `SYN` para muitas portas e recebendo `RST` | Port scan (ex.: `nmap -sS`) |
| Pacotes com flags estranhas (`FIN+PSH+URG` ou nenhuma) | Scans furtivos (Xmas, Null) |
| Conexões curtas e regulares para o mesmo destino | Beaconing de malware (C2) |
| Volume alto de UDP/53 para um único domínio | DNS tunneling |

Filtros úteis no Wireshark:

```text
tcp.flags.syn == 1 && tcp.flags.ack == 0     # só os SYN iniciais
tcp.flags.reset == 1                         # resets (portas fechadas, conexões recusadas)
tcp.analysis.retransmission                  # perdas e problemas de rede
udp && !dns                                  # UDP que não é DNS
```

Para ver as conexões da sua máquina:

```bash
ss -tan state established    # Linux: conexões TCP ativas
netstat -ano                 # Windows: conexões e o PID do processo
```

## Teste seu conhecimento

1. O servidor respondeu `SYN-ACK` com `ack=7001`. Qual era o `seq` do SYN do cliente?
2. Por que ataques de amplificação usam UDP e não TCP?
3. Um IP interno manda `SYN` para as portas 1 a 1024 de vários servidores em poucos segundos. O que é?

<details markdown="1">
<summary>Respostas</summary>

1. `7000`.
2. Porque o UDP não tem handshake, então é possível falsificar o IP de origem e as respostas vão para a vítima.
3. Um port scan, provavelmente parte de reconhecimento ou movimentação lateral.

</details>

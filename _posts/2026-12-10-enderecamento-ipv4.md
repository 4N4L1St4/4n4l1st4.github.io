---
title: "Endereçamento IPv4: máscara, CIDR e faixas especiais"
icone: network-wired
date: 2026-12-10 08:20:00 -0300
categories: [Fundamentos, Redes]
tags: [fundamentos, redes, ipv4, cidr]
description: "Como ler um endereço IP, calcular sub-redes e reconhecer faixas privadas e especiais nos logs."
image:
  path: /assets/img/posts/enderecamento-ipv4.webp
  alt: "Capa: Endereçamento IPv4: máscara, CIDR e faixas especiais"
---

Todo log de firewall, proxy ou SIEM tem um campo `src_ip` e um `dst_ip`. Saber ler esses números, e dizer
na hora se um IP é interno, externo ou "estranho", é uma das habilidades mais usadas por um analista.

## Estrutura

Um endereço IPv4 tem **32 bits**, escritos como 4 números de 0 a 255 (os **octetos**):

```text
192.168.0.10
11000000.10101000.00000000.00001010
```

O endereço tem duas partes: **rede** e **host**. Quem diz onde termina uma e começa a outra é a **máscara**.

## Máscara e CIDR

A máscara marca com bits `1` a parte de rede. A notação **CIDR** (`/n`) diz quantos bits são de rede.

| CIDR | Máscara | Endereços no bloco | Hosts utilizáveis |
|---|---|---|---|
| /8 | 255.0.0.0 | 16.777.216 | 16.777.214 |
| /16 | 255.255.0.0 | 65.536 | 65.534 |
| /24 | 255.255.255.0 | 256 | 254 |
| /26 | 255.255.255.192 | 64 | 62 |
| /30 | 255.255.255.252 | 4 | 2 |
| /32 | 255.255.255.255 | 1 | 1 (um host específico) |

Regra: **hosts = 2^(32 − n) − 2**. Subtraímos 2 porque o primeiro endereço identifica a **rede** e o último é o **broadcast**.

**Exemplo:** `192.168.1.77/26`

- O bloco tem 64 endereços. Os blocos /26 começam em .0, .64, .128 e .192.
- 77 está no bloco que começa em **.64**.
- Rede: `192.168.1.64`. Broadcast: `192.168.1.127`. Hosts: `.65` a `.126`.

Confira com uma ferramenta:

```bash
ipcalc 192.168.1.77/26
```

## Classes (histórico)

Antes do CIDR (1993), os blocos eram fixos por **classe**. Hoje não se usam mais para roteamento, mas o termo
aparece em provas e documentação antiga:

| Classe | Primeiro octeto | Máscara padrão |
|---|---|---|
| A | 1–126 | /8 |
| B | 128–191 | /16 |
| C | 192–223 | /24 |
| D | 224–239 | Multicast |
| E | 240–255 | Reservado |

O 127 não entra na classe A: é reservado para **loopback**.

## Faixas que todo analista precisa reconhecer

| Faixa | Uso | O que significa num log |
|---|---|---|
| `10.0.0.0/8` | Privada (RFC 1918) | Rede interna |
| `172.16.0.0/12` (172.16 a 172.31) | Privada (RFC 1918) | Rede interna. Atenção: 172.32.x.x já é público |
| `192.168.0.0/16` | Privada (RFC 1918) | Rede interna, comum em casa e filiais |
| `127.0.0.0/8` | Loopback | A própria máquina |
| `169.254.0.0/16` | APIPA / link-local | A máquina **não conseguiu IP pelo DHCP** |
| `100.64.0.0/10` | CGNAT | IP compartilhado da operadora |
| `0.0.0.0` | "Qualquer endereço" | Serviço escutando em todas as interfaces |
| `255.255.255.255` | Broadcast limitado | Ex.: descoberta DHCP |

IPs privados não são roteados na internet. Para sair, passam por **NAT**, que troca o IP privado pelo público
do roteador ou firewall. Por isso, num log de servidor externo, várias máquinas internas aparecem com o mesmo IP.

> Um host interno com IP `169.254.x.x` não é um ataque: é um sinal de falha no DHCP.
> Já um IP privado aparecendo como **origem** em tráfego que chega da internet indica **spoofing** ou erro de roteamento.
{: .prompt-tip }

## Uso em segurança

- **Regras de firewall e SIEM** usam CIDR: `src_ip IN 10.20.0.0/16` cobre todo um site.
- **Segmentação**: servidores, usuários e IoT em sub-redes separadas limitam a **movimentação lateral**.
- **Investigação**: separar interno de externo é o primeiro passo para saber se um alerta é saída de dados ou tráfego entre máquinas da casa.
- **Inventário**: saber qual sub-rede pertence a qual área (ver [PHPIPAM](/posts/noc-e-ferramentas/)).

## Teste seu conhecimento

1. Quantos hosts utilizáveis há em um /28?
2. `172.20.5.9` é público ou privado? E `172.40.5.9`?
3. Uma estação aparece com IP `169.254.13.2`. Qual a causa provável?

<details markdown="1">
<summary>Respostas</summary>

1. 2^4 − 2 = **14**.
2. `172.20.5.9` é privado (está em 172.16.0.0/12). `172.40.5.9` é público.
3. Não recebeu endereço do servidor DHCP.

</details>

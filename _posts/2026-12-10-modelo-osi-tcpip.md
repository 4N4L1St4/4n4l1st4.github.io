---
title: "Modelos OSI e TCP/IP: como os dados atravessam a rede"
icone: layer-group
date: 2026-12-10 08:10:00 -0300
categories: [Fundamentos, Redes]
tags: [fundamentos, redes, osi, tcp/ip]
description: "As camadas da comunicação em rede, o encapsulamento e como usar esse mapa para investigar falhas e ataques."
image:
  path: /assets/img/posts/modelo-osi-tcpip.webp
  alt: "Capa: Modelos OSI e TCP/IP: como os dados atravessam a rede"
---

Quando você abre um site, sua mensagem passa por várias "etapas" até virar sinal elétrico no cabo e voltar a
ser página do outro lado. Os modelos **OSI** e **TCP/IP** dão nome a essas etapas. Para quem defende, eles são
um mapa: dizem **onde** olhar quando algo dá errado.

## O modelo OSI (7 camadas)

| # | Camada | O que faz | Exemplos | Unidade de dados |
|---|---|---|---|---|
| 7 | Aplicação | Serviço usado pelo programa | HTTP, DNS, SMTP, SSH | Dados |
| 6 | Apresentação | Formato, codificação, criptografia | TLS, UTF-8, JPEG | Dados |
| 5 | Sessão | Abre, mantém e fecha diálogos | RPC, NetBIOS | Dados |
| 4 | Transporte | Entrega entre processos (portas) | TCP, UDP | Segmento / datagrama |
| 3 | Rede | Endereçamento lógico e roteamento | IP, ICMP | Pacote |
| 2 | Enlace | Entrega no segmento local (MAC) | Ethernet, Wi-Fi, ARP, VLAN | Quadro (*frame*) |
| 1 | Física | Bits no meio físico | Cabo, fibra, rádio | Bits |

Um jeito de decorar, de cima para baixo: **"Assim Ponho Sete Tijolos Rápido Em Fila"**.

## O modelo TCP/IP (4 camadas)

O OSI é o modelo **didático**. O que a internet usa de fato é o **TCP/IP**, que junta camadas:

| TCP/IP | Corresponde no OSI |
|---|---|
| Aplicação | 7, 6 e 5 |
| Transporte | 4 |
| Internet | 3 |
| Acesso à rede | 2 e 1 |

## Encapsulamento

Cada camada **acrescenta um cabeçalho** ao que recebeu da camada de cima, como envelopes dentro de envelopes:

```text
[ Ethernet | IP | TCP | HTTP: GET /index.html ... ] FCS
   cam. 2   c.3   c.4          cam. 7
```

No destino, o processo inverte: cada camada lê e remove o seu cabeçalho. É exatamente isso que o
**Wireshark** mostra no painel de detalhes do pacote, uma linha por camada.

## Usando as camadas para investigar

| Sintoma ou ataque | Camada onde olhar |
|---|---|
| Cabo rompido, interface *down* | 1 |
| ARP spoofing, MAC flooding, VLAN hopping | 2 |
| IP spoofing, ping sweep, rota errada | 3 |
| Port scan, SYN flood | 4 |
| Certificado inválido, downgrade de TLS | 6 |
| SQL injection, XSS, DNS tunneling, phishing | 7 |

Ferramentas de segurança também se posicionam nas camadas:

- **Switch**: camada 2. **Roteador**: camada 3.
- **Firewall tradicional**: camadas 3 e 4 (IP e porta).
- **NGFW e WAF**: até a camada 7 (entendem a aplicação).
- **IDS/IPS**: leem várias camadas e comparam com assinaturas.

## Na prática

Veja as camadas no seu próprio computador:

```bash
ip link            # camada 2: interfaces e endereços MAC
ip addr            # camada 3: endereços IP
ip route           # camada 3: rotas
ss -tulpn          # camada 4: portas TCP/UDP abertas e o processo dono
curl -I https://example.com   # camada 7: cabeçalhos HTTP
```

No Windows, os equivalentes são `ipconfig /all`, `route print` e `netstat -ano`.

## Teste seu conhecimento

1. Um firewall que bloqueia apenas por IP e porta atua em quais camadas?
2. Em qual camada atua um ataque de ARP spoofing?
3. Qual a unidade de dados da camada 3?

<details markdown="1">
<summary>Respostas</summary>

1. Camadas 3 e 4.
2. Camada 2 (enlace).
3. Pacote.

</details>

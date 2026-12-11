---
title: "Wireshark na prática: capturar, filtrar e investigar tráfego"
icone: magnifying-glass-chart
date: 2026-12-11 08:10:00 -0300
categories: [Blue Team, N1]
tags: [blue team, wireshark, redes, pcap]
description: "Como capturar tráfego, usar filtros de captura e de exibição, seguir conversas e reconhecer scans, C2 e exfiltração num PCAP."
image:
  path: /assets/img/posts/wireshark-na-pratica.webp
  alt: "Capa: Wireshark na prática: capturar, filtrar e investigar tráfego"
---

O **Wireshark** mostra cada pacote que passa pela placa de rede, camada por camada. Para quem defende, é a
ferramenta que responde à pergunta "o que **realmente** trafegou?", quando o log não basta.

## Capturando

1. Escolha a interface (Ethernet, Wi-Fi, ou `any` no Linux).
2. Opcional: defina um **filtro de captura** para não gravar tudo.
3. Inicie a captura, reproduza o problema, pare e salve em `.pcapng`.

No servidor, sem interface gráfica, capture com `tcpdump` e abra depois no Wireshark:

```bash
sudo tcpdump -i eth0 -w captura.pcap host 10.0.20.15 and not port 22
```

> Captura de tráfego pode conter senhas, cookies e dados pessoais. Só capture em redes que você administra
> ou com autorização, e trate os arquivos `.pcap` como dados sensíveis.
{: .prompt-warning }

## Dois tipos de filtro

| | Filtro de **captura** (BPF) | Filtro de **exibição** |
|---|---|---|
| Quando | Antes de capturar | Depois, durante a análise |
| Efeito | O que não casa **nem é gravado** | Só esconde da tela |
| Sintaxe | `host 10.0.0.5 and port 443` | `ip.addr == 10.0.0.5 && tcp.port == 443` |

Filtros de exibição que mais uso:

```text
ip.addr == 10.0.20.15                 # tudo de/para um host
ip.src == 10.0.20.15 && !(ip.dst == 10.0.0.0/8)   # o host falando com a internet
tcp.flags.syn == 1 && tcp.flags.ack == 0          # inícios de conexão (scan aparece aqui)
tcp.flags.reset == 1                  # conexões recusadas
http.request                          # requisições HTTP (método, host, URI)
http.request.method == "POST"         # envio de dados
dns.qry.name contains "xyz"           # consultas DNS por nome
dns.flags.rcode == 3                  # respostas NXDOMAIN (DGA?)
tls.handshake.extensions_server_name  # SNI: o nome do site, mesmo com HTTPS
smb2 || dcerpc                        # tráfego Windows (movimentação lateral)
frame.len > 1000 && udp.port == 53    # DNS grande demais (tunneling?)
```

## Ferramentas do menu que economizam horas

- **Follow → TCP/HTTP Stream:** reconstrói a conversa inteira em texto.
- **Statistics → Conversations:** quem falou com quem, quantos bytes. Ordene por bytes para achar exfiltração.
- **Statistics → Protocol Hierarchy:** que protocolos existem na captura. Coisas estranhas aparecem logo.
- **Statistics → Endpoints:** lista de IPs, útil para enriquecer com reputação.
- **File → Export Objects → HTTP/SMB:** extrai arquivos transferidos (por exemplo, o executável que o malware baixou).
- **Statistics → I/O Graph:** volume no tempo. *Beaconing* aparece como picos regulares.

## Reconhecendo padrões de ataque

| O que você vê | Provável causa |
|---|---|
| Um IP manda `SYN` para dezenas de portas e recebe `RST` | Port scan |
| ARP de um IP com **dois MACs diferentes** | ARP spoofing (`arp.duplicate-address-detected`) |
| Conexões a cada 60 s exatos para o mesmo IP, pouco volume | Beaconing de C2 |
| Consultas DNS com subdomínios longos e aleatórios | DNS tunneling ou DGA |
| `POST` grande para IP sem nome, fora do horário | Exfiltração |
| Download de `.exe`/`.dll`/`.ps1` por HTTP logo após abrir um e-mail | Entrega de malware |
| Muitos `NTLMSSP_AUTH` / SMB para vários hosts a partir de uma estação | Movimentação lateral |

## Exercício guiado

1. Baixe um PCAP de treino em [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/)
   (os arquivos são protegidos por senha, informada no site; abra **só numa VM**).
2. Em *Statistics → Conversations*, encontre a estação infectada (geralmente o IP interno com mais conexões externas).
3. Filtre `http.request || tls.handshake.type == 1` e liste os domínios contatados.
4. Use *Export Objects → HTTP* para achar o arquivo baixado e calcule o hash (`sha256sum`).
5. Escreva os IOCs: IP, domínio, hash, horário.

Outras fontes de PCAPs: [Netresec](https://www.netresec.com/?page=PcapFiles) e os desafios do
[CyberDefenders](https://cyberdefenders.org/).

## Teste seu conhecimento

1. Qual a diferença entre um filtro de captura e um filtro de exibição?
2. Como descobrir o site acessado numa conexão HTTPS sem decifrar o tráfego?
3. Qual recurso do Wireshark ajuda a encontrar o host que mais enviou dados para fora?

<details markdown="1">
<summary>Respostas</summary>

1. O de captura decide o que é gravado (o resto é perdido). O de exibição só esconde pacotes já capturados.
2. Pelo **SNI** no *Client Hello* do TLS (`tls.handshake.extensions_server_name`) ou pela consulta DNS anterior.
3. *Statistics → Conversations*, ordenando por bytes.

</details>

---
title: "Superfície de ataque externa: ver a empresa como o atacante vê (OSINT e varredura autorizada)"
icone: satellite-dish
date: 2026-12-11 08:30:00 -0300
categories: [Purple Team, N1]
tags: [purple team, asm, osint, nmap, shodan, inventário, reconhecimento]
description: "Gestão da superfície de ataque externa (ASM): descobrir domínios, subdomínios, IPs e serviços expostos com fontes públicas e varredura autorizada, comparar com o inventário e detectar o reconhecimento feito por terceiros."
image:
  path: /assets/img/posts/superficie-de-ataque-externa.webp
  alt: "Capa: Superfície de ataque externa: ver a empresa como o atacante vê (OSINT e varredura autorizada)"
---

O primeiro passo de quase todo ataque é o **reconhecimento**: descobrir o que a empresa expõe na internet. O
Purple Team faz o mesmo exercício, com autorização, para responder: **o que temos exposto que não sabíamos? o que
está exposto e vulnerável?** Esse trabalho contínuo se chama **gestão da superfície de ataque externa** (ASM).

## Fontes públicas (OSINT passivo)

Sem enviar um único pacote para a empresa, dá para descobrir muito:

| Fonte | O que revela |
|---|---|
| **Registros de certificados** (crt.sh, Censys) | Subdomínios, inclusive de homologação, que receberam certificados |
| **DNS público e DNS passivo** | Registros A, MX, TXT; histórico de IPs |
| **WHOIS e registro.br** | Domínios registrados pela empresa |
| **Shodan, Censys** | Serviços expostos em IPs da empresa, versões, certificados |
| **Blocos de IP** (ASN, LACNIC) | Faixas pertencentes à empresa |
| **GitHub e repositórios públicos** | Código, configurações e, às vezes, segredos vazados |
| **Vazamentos de credenciais** (serviços de monitoramento) | Contas corporativas em vazamentos |
| **Buscadores** | Documentos, painéis e páginas de login indexados |

Exemplo: listar subdomínios que já receberam certificado.

```bash
curl -s 'https://crt.sh/?q=%25.exemplo.com.br&output=json' \
  | jq -r '.[].name_value' | tr 'A-Z' 'a-z' | sed 's/^\*\.//' | sort -u
```

Ferramentas como **Amass** e **subfinder** combinam dezenas dessas fontes automaticamente.

## Varredura ativa autorizada

Com autorização por escrito e janela combinada, a varredura confirma o que está realmente acessível.

```bash
# descoberta de portas comuns em uma faixa autorizada (exemplo de documentação)
nmap -sS -T3 --top-ports 1000 -oA externo-$(date +%F) 203.0.113.0/28

# identificação de serviço e versão só nas portas abertas
nmap -sV -p 22,443,3389,8443 -oA versoes-$(date +%F) 203.0.113.10
```

Boas práticas:

- avise o SOC e o provedor de nuvem quando exigido, e registre o IP de origem do teste;
- comece com velocidade moderada (`-T3`) para não derrubar equipamentos frágeis;
- guarde os resultados com data (`-oA`): a comparação entre varreduras mostra o que mudou.

Para checar rapidamente HTTP em muitos hosts, ferramentas como **httpx** (ProjectDiscovery) trazem título, código e
tecnologia de cada página.

## Comparar com o inventário

O valor do ASM está na diferença:

| Situação | Exemplo | Ação |
|---|---|---|
| Exposto e conhecido | Portal de clientes | Verificar versões e vulnerabilidades |
| **Exposto e desconhecido** | `homolog-portal.exemplo.com.br` esquecido | Achar o dono, desligar ou proteger |
| **Serviço que não deveria estar exposto** | RDP (3389) ou SMB (445) na internet | Fechar imediatamente; é um dos vetores mais explorados |
| Exposto com versão vulnerável | VPN com CVE no KEV | Corrigir com urgência (ciclo de vulnerabilidades) |

Itens desconhecidos e serviços administrativos expostos são, com frequência, os achados mais valiosos de todo o
trabalho de Purple Team.

## O lado da detecção

Atacantes fazem o mesmo reconhecimento. O que dá para ver:

- **varreduras** no firewall e no IDS: muitas portas ou muitos destinos a partir do mesmo IP em pouco tempo;
- **enumeração web**: rajadas de 404 de um mesmo IP, *user-agents* de ferramentas conhecidas;
- **tentativas de login** em serviços expostos (VPN, webmail, portais) logo após uma varredura.

A varredura autorizada do Purple Team é o teste perfeito dessas regras: o SOC deve ver o IP de teste aparecer.

```text
# Exemplo (lógica de regra no SIEM): varredura horizontal no firewall
origem externa, ação negada, destinos distintos >= 50 em 5 minutos, mesma porta
```

## Reconhecimento interno

Dentro da rede, o equivalente é a descoberta de hosts, compartilhamentos e contas (aula de
[pós-exploração e telemetria](/posts/pos-exploracao-e-telemetria/)). O mesmo princípio vale: execute, observe e
melhore a detecção.

## Teste seu conhecimento

1. Por que os registros de transparência de certificados são uma boa fonte de subdomínios?
2. Qual o tipo de achado mais valioso no ASM?
3. Como a varredura autorizada também testa a defesa?

<details markdown="1">
<summary>Respostas</summary>

1. Porque todo certificado emitido por uma autoridade pública é registrado em logs públicos, incluindo subdomínios
   de homologação e sistemas internos que receberam certificado.
2. Ativos expostos que ninguém conhecia e serviços administrativos (RDP, SMB, painéis) expostos à internet.
3. Porque o SOC deve detectar a varredura vinda do IP de teste. Se não detectar, as regras de varredura e de
   enumeração precisam de ajuste.

</details>

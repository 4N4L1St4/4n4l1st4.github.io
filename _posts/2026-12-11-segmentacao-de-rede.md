---
title: "Segmentação de rede, zonas de confiança e microsegmentação"
icone: sitemap
date: 2026-12-11 11:30:00 -0300
categories: [Blue Team, N1]
tags: [blue team, segmentação, firewall, dmz, zero trust, arquitetura]
description: "Por que segmentar a rede, como desenhar zonas de confiança, uma matriz de fluxos para um ambiente corporativo simples e como monitorar o tráfego entre zonas."
image:
  path: /assets/img/posts/segmentacao-de-rede.webp
  alt: "Capa: Segmentação de rede, zonas de confiança e microsegmentação"
---

Numa rede "plana", qualquer máquina fala com qualquer outra. Basta uma estação comprometida para o atacante
alcançar servidores, backups e controladores de domínio. **Segmentar** é dividir a rede em zonas e só permitir
entre elas o tráfego necessário. Isso limita o estrago e cria pontos onde o tráfego pode ser observado.

## Conceitos

| Conceito | O que é |
|---|---|
| **Segmentação** | Dividir a rede em zonas (VLANs/sub-redes) com um firewall controlando o tráfego entre elas |
| **Zona de confiança** | Conjunto de ativos com o mesmo nível de risco e as mesmas regras |
| **DMZ** | Zona para serviços expostos à internet, separada da rede interna |
| **Microsegmentação** | Regras por servidor ou aplicação, não só por zona (firewall de host, Network Policies no Kubernetes, NSX) |
| **Negar por padrão** | Tudo bloqueado; só o que tem justificativa é liberado |
| **Zero Trust** | Não confiar em nada só por estar "dentro"; cada acesso é verificado (identidade, dispositivo, contexto) |

## Zonas típicas de um ambiente corporativo

```text
                    Internet
                       │
                 [Firewall de borda]
             ┌─────────┼──────────────┐
           DMZ        VPN         Wi-Fi visitantes (só internet)
       (web, proxy    │
        reverso, MX)  │
             └────[Firewall interno]────┐
      ┌──────────┬──────────┬───────────┼────────────┐
  Usuários   Servidores   Banco de    Gestão       Backup
  (estações)  de aplicação  dados    (admins, jump  (isolado,
                                      server, SIEM)  imutável)
                         Controladores de domínio (zona própria)
```

## Matriz de fluxos

O documento mais útil de uma segmentação é a **matriz de fluxos**: quem fala com quem, em que porta e por quê.

| Origem | Destino | Portas | Justificativa |
|---|---|---|---|
| Usuários | Servidores de aplicação | 443 | Acesso aos sistemas |
| Usuários | Controladores de domínio | 53, 88, 135, 389, 445, 464, 636, 3268, 49152–65535 | Autenticação e GPO |
| Servidores de aplicação | Banco de dados | 1433 / 5432 | Somente os servidores da aplicação |
| **Gestão (jump server)** | Servidores | 22, 3389, 5985/5986 | Administração **só** a partir daqui |
| Todos | SIEM | 514, 1514 | Envio de logs |
| Servidores | Backup | Porta do agente | Backup iniciado pelo servidor de backup |
| Usuários | Usuários | **Nenhuma** | Estações não precisam falar entre si |
| Qualquer interna | Internet | 443 via proxy | Navegação controlada |

> Bloquear **estação → estação** (SMB 445, RDP 3389, WinRM 5985) é uma das medidas que mais dificultam
> movimentação lateral e ransomware. Pode ser feito no firewall do próprio Windows via GPO, sem mexer na rede.
{: .prompt-tip }

## Como chegar lá sem parar a empresa

1. **Inventário e observação:** colete os fluxos reais por algumas semanas (NetFlow, logs do firewall, Zeek).
2. **Desenhe as zonas** e a matriz de fluxos a partir do que foi observado.
3. **Comece pelas zonas críticas:** backup, controladores de domínio, gestão.
4. Aplique regras em **modo de log** primeiro, com bloqueio só depois de confirmar que nada legítimo é afetado.
5. Revise a matriz periodicamente: regras temporárias costumam virar permanentes.

## O que o Blue Team monitora

- **Negações entre zonas internas:** uma estação tentando 445 em muitas outras é movimentação lateral ou worm.
- Acesso administrativo (RDP, SSH, WinRM) **fora** do jump server.
- Servidores acessando a internet diretamente, sem passar pelo proxy.
- Mudanças nas regras do firewall (quem alterou, quando, com qual chamado).

```text
index=firewall action=blocked src_zone=usuarios dest_zone=usuarios dest_port IN (445, 3389, 5985)
| stats dc(dest_ip) as destinos values(dest_port) as portas by src_ip
| where destinos > 10
```

As regras de [firewall da aba Detecção](/deteccao/) trazem exemplos de varredura interna e acesso a portas administrativas.

## Teste seu conhecimento

1. Qual o objetivo principal da segmentação do ponto de vista de um ataque?
2. Por que as estações de usuários não precisam se comunicar entre si?
3. O que é um jump server e por que ele ajuda na detecção?

<details markdown="1">
<summary>Respostas</summary>

1. Limitar a movimentação lateral e o alcance de um comprometimento.
2. Porque o trabalho delas é com servidores e com a internet; tráfego estação → estação costuma ser movimentação lateral ou propagação de malware.
3. É o único ponto autorizado para administração remota. Qualquer acesso administrativo vindo de outro lugar vira um alerta claro.

</details>

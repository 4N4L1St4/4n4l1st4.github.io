---
title: "Zero Trust e arquitetura defensiva: dos princípios a uma proposta para a empresa"
icone: building-shield
date: 2026-12-10 22:10:00 -0300
categories: [Blue Team, N3]
tags: [blue team, zero trust, arquitetura, segmentação, identidade, nist 800-207]
description: "O que Zero Trust significa de verdade (NIST 800-207 e o modelo de maturidade da CISA), modelo de camadas para administração, ZTNA no lugar da VPN, e um roteiro para escrever uma proposta de arquitetura defensiva com prioridades."
image:
  path: /assets/img/posts/zero-trust-e-arquitetura-defensiva.webp
  alt: "Capa: Zero Trust e arquitetura defensiva: dos princípios a uma proposta para a empresa"
---

No N1 você viu [segmentação e zonas de confiança](/posts/segmentacao-de-rede/). No N3 a conversa é de
**arquitetura**: como a empresa deveria ser desenhada para que um atacante, ao entrar, encontre o mínimo de acesso
e o máximo de visibilidade. "Zero Trust" virou slogan de fornecedor, mas os princípios são sólidos e ajudam a
organizar uma proposta coerente.

## Os princípios

O NIST SP 800-207 resume a ideia: **nenhuma confiança implícita por estar "dentro da rede"**. Cada acesso é
decidido com base em quem pede, de que dispositivo, para qual recurso, em que contexto, e reavaliado
continuamente.

1. **Verificar explicitamente:** identidade forte, estado do dispositivo, localização, risco.
2. **Menor privilégio:** acesso só ao necessário, pelo tempo necessário (*just-in-time*, *just-enough*).
3. **Assumir o comprometimento:** segmentar para limitar o estrago, monitorar tudo, cifrar o tráfego.

Na arquitetura do NIST, um **ponto de decisão** (PDP) avalia a política e um **ponto de aplicação** (PEP) libera ou
bloqueia o acesso: um proxy de acesso, um gateway de aplicação, o próprio provedor de identidade com acesso
condicional.

## Os pilares (modelo de maturidade da CISA)

| Pilar | Tradicional | Avançado |
|---|---|---|
| **Identidade** | Senha, MFA só para alguns | MFA resistente a phishing para todos, acesso condicional por risco |
| **Dispositivos** | Inventário parcial | Só dispositivos gerenciados e saudáveis acessam dados sensíveis |
| **Redes** | Perímetro, rede interna plana | Microssegmentação, tráfego interno cifrado |
| **Aplicações** | Expostas na rede interna, VPN | Acesso por aplicação (ZTNA), autenticação em todas |
| **Dados** | Sem classificação | Classificados, rotulados, com controle de acesso e DLP |

Transversais aos pilares: **visibilidade e análise** (logs de tudo), **automação** e **governança**.

## Identidade é o novo perímetro

Os incidentes do N2 e do N3 mostram o mesmo padrão: o atacante rouba credenciais e se move com elas. As medidas
de maior retorno:

- **MFA resistente a phishing** (FIDO2, Windows Hello for Business) para administradores primeiro, depois para
  todos;
- **Acesso condicional:** bloquear autenticação legada, exigir dispositivo gerenciado para dados sensíveis,
  avaliar risco de login;
- **Modelo de camadas** (*tiering*, hoje chamado pela Microsoft de *Enterprise Access Model*):

| Camada | Contém | Regra |
|---|---|---|
| **0** (controle) | Controladores de domínio, ADFS/Entra Connect, PKI, gestão de identidade | Administradores da camada 0 **só** fazem logon em sistemas da camada 0 |
| **1** (servidores) | Servidores e aplicações | Administradores de servidores não fazem logon em estações |
| **2** (usuários) | Estações e dispositivos | Suporte de estações não tem acesso a servidores |

O objetivo é impedir exatamente o que aconteceu no [caso forense completo](/posts/caso-forense-completo/): uma
credencial de servidor exposta em uma estação. Complementos: **estações de acesso privilegiado** (PAW) para a
administração, **LAPS** para senhas de administrador local únicas, contas de serviço gerenciadas (gMSA) e grupos
privilegiados quase vazios.

## Rede: de perímetro para segmentos

- **ZTNA em vez de VPN ampla:** o usuário remoto acessa aplicações específicas, não a rede inteira. Uma VPN
  comprometida (vetor de muitos incidentes) passa a dar acesso a muito menos coisa.
- **Microssegmentação:** regras entre servidores do mesmo segmento, idealmente aplicadas no próprio host ou no
  hipervisor. Comece pelos ativos críticos.
- **Estações não conversam entre si:** SMB, RDP e WinRM entre estações bloqueados no firewall do host. Isso sozinho
  freia ransomware e movimento lateral.
- **Saída controlada:** servidores só acessam a internet pelo proxy, para destinos permitidos.

## Visibilidade por projeto

Zero Trust sem logs é só bloqueio. A arquitetura deve prever:

- telemetria de endpoint (EDR + Sysmon) em 100% dos ativos, com alerta para agente parado;
- logs de identidade (AD, Entra ID), de rede (firewall, DNS, proxy) e de nuvem centralizados;
- retenção suficiente para investigar (pelo menos 90 dias de acesso rápido e 1 ano arquivado é um bom ponto de
  partida);
- **horário sincronizado** (NTP) em todos os sistemas, para a linha do tempo fazer sentido.

## Escrevendo a proposta de arquitetura defensiva

Uma proposta convincente parte da realidade e prioriza. Estrutura sugerida:

1. **Contexto:** ativos críticos, ameaças relevantes (perfil de ameaça da CTI), incidentes recentes.
2. **Estado atual:** autoavaliação por pilar (aula de [CIS e D3FEND](/posts/cis-controls-e-d3fend/)), com
   evidências.
3. **Estado desejado em 2 a 3 anos**, por pilar.
4. **Roteiro em ondas**, cada uma com benefício, custo, esforço e dependências:

| Onda | Itens | Por quê primeiro |
|---|---|---|
| 1 (0–6 meses) | MFA resistente a phishing para administradores; LAPS; bloqueio de SMB/RDP entre estações; alerta de agente EDR parado | Baixo custo, alto impacto contra os ataques mais comuns |
| 2 (6–12 meses) | Modelo de camadas no AD; PAW; acesso condicional para todos; retenção de logs | Fecha o caminho de credenciais para o domínio |
| 3 (12–24 meses) | ZTNA substituindo a VPN; microssegmentação dos sistemas críticos; classificação de dados | Mudanças estruturais, maior custo |

5. **Indicadores de sucesso:** porcentagem de administradores com MFA resistente a phishing, tempo de
   restauração testado, cobertura de telemetria, resultado de exercícios do Purple Team.
6. **Riscos de não fazer**, ligados a incidentes reais e ao perfil de ameaça.

## Teste seu conhecimento

1. Qual o problema da confiança implícita "por estar na rede interna"?
2. O que o modelo de camadas impede e como?
3. Por que bloquear SMB e RDP entre estações é uma medida de alto retorno?

<details markdown="1">
<summary>Respostas</summary>

1. Qualquer máquina comprometida dentro da rede passa a ter acesso amplo. O atacante que entra por uma estação ou
   pela VPN herda essa confiança e se move livremente.
2. Impede que credenciais de alto privilégio fiquem expostas em sistemas de menor confiança, proibindo que
   administradores de uma camada façam logon em camadas inferiores. Assim, comprometer uma estação não entrega a
   senha do domínio ou dos servidores.
3. Porque estações raramente precisam falar entre si por esses protocolos, enquanto ransomware e atacantes usam
   exatamente eles para se espalhar. O custo é baixo e o efeito sobre o movimento lateral é grande.

</details>

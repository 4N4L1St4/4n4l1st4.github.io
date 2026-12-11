---
title: "Varredura de diretórios: muitos 404 da mesma origem"
plataforma: WAF / Web
fonte: "Log de acesso do servidor web (Nginx, Apache, IIS) ou do WAF"
tatica: Reconhecimento
mitre: [T1595.003]
severidade: Baixa
teste: Produção
resumo: "Uma origem gerando dezenas de 'não encontrado' em URLs diferentes: ferramentas como gobuster e dirb procurando páginas escondidas."
---

## O que detecta

Um mesmo IP recebendo muitos **404 (não encontrado)** para **URLs diferentes** em pouco tempo.

## Por que importa

Antes de explorar, o atacante procura páginas esquecidas: `/admin`, `/backup.zip`, `/.git/`, `/phpmyadmin`,
`/.env`. Ferramentas como **gobuster**, **dirb**, **ffuf** e **nikto** testam milhares de caminhos de uma lista.
Cada caminho inexistente gera um 404. O alerta em si tem **prioridade baixa**, mas dá o **IP para acompanhar**:
se a mesma origem depois acertar algo (`200` em `/.env` ou `/.git/config`), o caso fica sério.

## Log necessário

O log de acesso do servidor web, igual à regra de [SQL injection](/deteccao/waf-sql-injection/).

## Regra Sigma

```yaml
title: Resposta 404 do servidor web
id: 5e1827e6-617e-4ead-a4bb-afe194218de7
name: web_404
status: experimental
description: Requisição web respondida com 404
author: 4n4l1st4
date: 2026-12-10
logsource:
  category: webserver
detection:
  selection:
    sc-status: 404
  condition: selection
level: informational
---
title: Varredura de diretórios web
id: ddc5a41c-8f74-404c-8695-1ceb81e0f823
status: experimental
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.reconnaissance
  - attack.t1595.003
correlation:
  type: value_count
  rules:
    - web_404
  group-by:
    - c-ip
  timespan: 1m
  condition:
    field: cs-uri-stem
    gte: 30
falsepositives:
  - Scanners de vulnerabilidade autorizados
  - Site com muitos links quebrados acessado por um crawler
level: low
```

## Regra Wazuh

```xml
<group name="local,web,accesslog,recon,">
  <rule id="100520" level="3">
    <if_sid>31101</if_sid>
    <id>^404$</id>
    <description>Web: 404 para $(srcip) em $(url)</description>
  </rule>

  <rule id="100521" level="8" frequency="30" timeframe="60">
    <if_matched_sid>100520</if_matched_sid>
    <same_srcip />
    <different_url />
    <description>Varredura de diretórios: 30+ URLs inexistentes em 1 minuto vindas de $(srcip)</description>
    <mitre>
      <id>T1595.003</id>
    </mitre>
  </rule>
</group>
```

A regra nativa **31101** do Wazuh agrupa respostas 4xx. A nossa separa o 404 e conta **URLs diferentes**
(`<different_url />`) do mesmo IP: um usuário que dá F5 numa página quebrada não dispara o alerta.

## Como testar

**Seguro em produção**, contra uma aplicação sua. São 40 requisições simples para páginas que não existem.

```bash
for i in $(seq 1 40); do curl -s -o /dev/null "https://APP.empresa.com/teste-deteccao-$i"; done
```

**Resultado esperado:** um alerta de nível 8 com o seu IP de origem.

## Falsos positivos

Scanners de vulnerabilidade autorizados (exceção pelo IP), crawlers de busca em sites com muitos links quebrados
(confira o User-Agent e o reverso do IP: `Googlebot` legítimo resolve para `*.googlebot.com`) e
monitoramentos sintéticos mal configurados.

## Resposta

1. Veja as URLs testadas: listas de WordPress, `.git`, `.env` e backups indicam ferramenta automatizada.
2. Procure respostas **200** para a mesma origem no mesmo período: o scanner encontrou algo?
3. Considere bloquear o IP no WAF por algumas horas e ativar *rate limiting*.
4. Se encontrou arquivos sensíveis expostos (`.env`, `.git/`, backups), remova-os do servidor e **troque os segredos** que estavam neles.

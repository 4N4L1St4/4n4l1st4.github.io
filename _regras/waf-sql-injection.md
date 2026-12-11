---
title: "Tentativa de SQL injection em requisição web"
plataforma: WAF / Web
fonte: "Log de acesso do servidor web (Nginx, Apache, IIS) ou do WAF"
tatica: Acesso Inicial
mitre: [T1190]
severidade: Média
teste: Produção
resumo: "Padrões de SQL injection na URL, como UNION SELECT, OR 1=1 e SLEEP(), indicando exploração de aplicação web."
---

## O que detecta

Requisições cuja URL contém padrões clássicos de **SQL injection**: `UNION SELECT`, `' OR '1'='1`, `SLEEP(`,
`BENCHMARK(`, `WAITFOR DELAY`, `information_schema`, comentários SQL e aspas codificadas (`%27`).

## Por que importa

SQL injection continua entre as falhas web mais exploradas. Permite ler o banco inteiro, contornar login e, em
alguns casos, executar comandos no servidor. Mesmo quando o **WAF bloqueia**, o alerta é útil: mostra **quem**
está atacando e **qual aplicação** está sendo testada.

O ponto de atenção é o **código de resposta**: um `200` para uma URL com payload de SQLi merece mais atenção
do que um `403` (bloqueado pelo WAF).

## Log necessário

O log de acesso padrão do servidor web (formato *combined*):

```text
203.0.113.77 - - [10/Dec/2026:10:15:32 -0300] "GET /produto.php?id=1%27%20UNION%20SELECT%20user,password%20FROM%20usuarios-- HTTP/1.1" 200 5123 "-" "sqlmap/1.8"
```

No Wazuh, colete com `<log_format>apache</log_format>` (serve também para Nginx).

> O log de acesso só registra a **URL**. Ataques no **corpo** de um POST não aparecem nele; para esses, é
> preciso o log do WAF (ModSecurity, FortiWeb, Cloudflare, AWS WAF).
{: .prompt-info }

## Regra Sigma

```yaml
title: Padrões de SQL injection na URL
id: ead4ec52-6aa2-4119-9ff8-7b1bec881c26
status: experimental
description: Detecta padrões comuns de SQL injection em logs de acesso web
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.initial-access
  - attack.t1190
logsource:
  category: webserver
detection:
  selection:
    cs-uri-query|re: "(?i)(union(\\s|%20|\\+|/\\*.*\\*/)+(all(\\s|%20|\\+)+)?select|(%27|')(\\s|%20|\\+)*(or|and)(\\s|%20|\\+)+(%27|')?\\d|sleep\\s*\\(|benchmark\\s*\\(|waitfor(\\s|%20|\\+)+delay|information_schema|(%27|')\\s*(--|%23|#))"
  condition: selection
falsepositives:
  - Scanners de vulnerabilidade autorizados
  - Aplicações que passam SQL legítimo na URL (má prática)
level: medium
```

## Regra Wazuh

```xml
<group name="local,web,accesslog,attack,">
  <rule id="100510" level="7">
    <if_group>accesslog</if_group>
    <url type="pcre2">(?i)(union(\s|%20|\+|/\*.*\*/)+(all(\s|%20|\+)+)?select|(%27|')(\s|%20|\+)*(or|and)(\s|%20|\+)+(%27|')?\d|sleep\s*\(|benchmark\s*\(|waitfor(\s|%20|\+)+delay|information_schema|(%27|')\s*(--|%23|#))</url>
    <description>Tentativa de SQL injection de $(srcip): $(url)</description>
    <mitre>
      <id>T1190</id>
    </mitre>
  </rule>

  <rule id="100511" level="12">
    <if_sid>100510</if_sid>
    <id>^200$</id>
    <description>SQL injection com resposta 200 (possível sucesso) de $(srcip): $(url)</description>
    <mitre>
      <id>T1190</id>
    </mitre>
  </rule>
</group>
```

No Wazuh, o código de resposta HTTP do log de acesso é decodificado no campo `id`. Por isso a segunda regra
usa `<id>^200$</id>` para separar o que passou pelo WAF.

## Como testar

**Seguro em produção**, contra uma aplicação **sua** e com o time da aplicação avisado. O payload é inofensivo
para uma aplicação bem escrita, e o WAF deve bloqueá-lo.

```bash
curl -s -o /dev/null -w "%{http_code}\n" "https://APP.empresa.com/?id=1%27%20OR%20%271%27%3D%271"
curl -s -o /dev/null -w "%{http_code}\n" "https://APP.empresa.com/?id=1%20UNION%20SELECT%20NULL--"
```

**Resultado esperado:**

- Com WAF: o `curl` mostra `403` e o SIEM gera alerta de nível 7.
- Sem WAF, ou se a aplicação responder `200`: alerta de nível 12. Isso **não** quer dizer que a aplicação é
  vulnerável, mas que o payload chegou até ela. Vale um teste de segurança na aplicação.

## Falsos positivos

Scanners autorizados (crie exceção pelo IP do scanner) e aplicações que passam texto livre na URL, como buscas
com aspas. Ajuste a expressão para a aplicação, em vez de desligar a regra.

## Resposta

1. Bloqueado (403)? Registre o IP de origem e acompanhe se o ataque continua ou muda de técnica.
2. Resposta 200: verifique o tamanho da resposta (respostas muito maiores que o normal indicam vazamento) e
   peça ao time da aplicação para verificar o parâmetro.
3. User-Agent `sqlmap`, `Havij` ou `python-requests` indica ferramenta automatizada: bloqueie o IP no WAF.

---
title: "SQL Server: várias falhas de login a partir da mesma origem"
plataforma: Banco de Dados
fonte: "Windows Application evento 18456 (MSSQLSERVER)"
tatica: Acesso a Credenciais
mitre: [T1110.001, T1110.003]
severidade: Alta
teste: Produção
resumo: "Rajada de falhas de autenticação no SQL Server, típica de força bruta na conta sa ou de malware que se espalha por bancos expostos."
---

## O que detecta

Muitas falhas de login no **SQL Server** (evento **18456**) vindas do **mesmo IP** em pouco tempo.

## Por que importa

SQL Server exposto, ou alcançável a partir de uma máquina comprometida, é alvo constante de força bruta,
principalmente contra a conta **`sa`**. Com acesso, o atacante lê os dados e, se o `xp_cmdshell` estiver
disponível, **executa comandos no servidor** (veja a regra
[xp_cmdshell habilitado](/deteccao/db-sqlserver-xp-cmdshell/)).

O evento 18456 traz o usuário, o motivo (código de *State*) e o IP do cliente:

```text
Login failed for user 'sa'. Reason: Password did not match that for the login provided. [CLIENT: 10.0.20.15]
```

## Log necessário

- No SQL Server: *Propriedades do servidor → Segurança → Auditoria de logon* = **Somente logons com falha**
  (ou Ambos). Isso grava o 18456 no log **Application** do Windows.
- No Wazuh, o canal `Application` já é coletado pela configuração padrão do agente.

## Regra Sigma

```yaml
title: SQL Server - falha de login
id: 27f661ad-b037-47fb-b0a0-125a1daaa749
name: falha_login_mssql
status: experimental
description: Falha de autenticação no SQL Server
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1110.001
logsource:
  product: windows
  service: application
detection:
  selection:
    Provider_Name|startswith: 'MSSQL'
    EventID: 18456
  condition: selection
level: low
---
title: SQL Server - força bruta a partir da mesma origem
id: 178aff54-2ebc-4414-ba1f-5effe0d50fc0
status: experimental
author: 4n4l1st4
date: 2026-12-10
correlation:
  type: event_count
  rules:
    - falha_login_mssql
  group-by:
    - Computer
  timespan: 5m
  condition:
    gte: 10
falsepositives:
  - Aplicação com senha de conexão errada ou expirada tentando reconectar
level: high
```

No log Application o IP do cliente vem **dentro do texto** da mensagem. Se o seu SIEM extrair esse IP para um
campo, agrupe por ele em vez de `Computer`.

## Regra Wazuh

```xml
<group name="local,windows,mssql,">
  <rule id="100410" level="3">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^18456$</field>
    <field name="win.system.providerName" type="pcre2">(?i)^MSSQL</field>
    <description>SQL Server: falha de login em $(win.system.computer)</description>
  </rule>

  <rule id="100411" level="12" frequency="10" timeframe="300">
    <if_matched_sid>100410</if_matched_sid>
    <same_field>win.system.computer</same_field>
    <description>SQL Server: 10+ falhas de login em 5 minutos em $(win.system.computer)</description>
    <mitre>
      <id>T1110.001</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Seguro em produção**, usando um **login que não existe**. Assim nenhuma conta real é bloqueada.

De uma máquina com o `sqlcmd` (ou o SQL Server Management Studio):

```bat
for /L %i in (1,1,12) do sqlcmd -S SERVIDOR_SQL -U teste_inexistente -P SenhaErrada -Q "select 1"
```

No Linux, com o `sqlcmd` instalado:

```bash
for i in $(seq 1 12); do sqlcmd -S SERVIDOR_SQL -U teste_inexistente -P SenhaErrada -Q "select 1"; done
```

**Resultado esperado:** doze eventos 18456 com `Reason: Could not find a login matching the name provided` e um
alerta de nível 12.

## Falsos positivos

Aplicações com **senha de conexão desatualizada** geram falhas constantes. São erros de configuração reais que
também valem ser corrigidos. Identifique a aplicação pelo IP e pelo usuário e corrija a origem, em vez de criar
exceção.

## Resposta

1. Qual o usuário alvo? Tentativas contra `sa` vindas de fora do servidor de aplicação são ataque quase certo.
2. Houve **login com sucesso** (evento 18453 ou 18454, se a auditoria de sucesso estiver ativa) depois das falhas?
3. Bloqueie a origem, desabilite o `sa` (ou renomeie) e confirme que o SQL Server não está exposto à internet.

---
title: "SQL Server: xp_cmdshell habilitado"
plataforma: Banco de Dados
fonte: "Windows Application evento 15457 (MSSQLSERVER)"
tatica: Execução
mitre: [T1505.001]
severidade: Crítica
teste: Homologação
resumo: "Ativação do xp_cmdshell, que permite executar comandos do sistema operacional a partir de uma consulta SQL."
---

## O que detecta

A mudança da opção `xp_cmdshell` de **0 para 1** no SQL Server. O SQL Server registra toda mudança de
configuração no evento **15457**:

```text
Configuration option 'xp_cmdshell' changed from 0 to 1. Run the RECONFIGURE statement to install.
```

## Por que importa

O `xp_cmdshell` executa **comandos do Windows** com a conta de serviço do SQL Server:

```sql
EXEC xp_cmdshell 'whoami';
```

Ele vem **desabilitado** por padrão. Quem consegue acesso de `sysadmin`, por força bruta ou SQL injection,
costuma habilitá-lo para baixar ferramentas, criar usuários ou instalar ransomware. Em ambiente bem configurado,
ninguém deveria ligá-lo.

## Log necessário

Nenhuma configuração extra: o 15457 é gravado no log **Application** sempre que se roda `sp_configure`. No
Wazuh, o canal `Application` já é coletado por padrão.

## Regra Sigma

```yaml
title: SQL Server - xp_cmdshell habilitado
id: 82b6d308-7d64-4ae7-9a24-bf5acbe1b2dc
status: experimental
description: Detecta a ativação do xp_cmdshell no SQL Server
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.persistence
  - attack.t1505.001
logsource:
  product: windows
  service: application
detection:
  selection:
    Provider_Name|startswith: 'MSSQL'
    EventID: 15457
    Data|contains: 'xp_cmdshell'
  condition: selection
falsepositives:
  - Ativação aprovada para uma tarefa administrativa pontual
level: critical
```

A regra Sigma pega **qualquer** mudança no `xp_cmdshell`, inclusive desligar. O jeito de os valores antigo e
novo aparecerem varia entre SIEMs, e a versão Wazuh abaixo já filtra só o `0 → 1`.

## Regra Wazuh

```xml
<group name="local,windows,mssql,">
  <rule id="100420" level="14">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^15457$</field>
    <field name="win.system.message" type="pcre2">(?i)xp_cmdshell.+from 0 to 1</field>
    <description>SQL Server: xp_cmdshell HABILITADO em $(win.system.computer)</description>
    <mitre>
      <id>T1505.001</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Somente em homologação.** Mesmo que por segundos, o servidor fica com execução de comandos liberada.

Num SQL Server de homologação, como `sysadmin`:

```sql
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
-- desfaz
EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;
EXEC sp_configure 'show advanced options', 0; RECONFIGURE;
```

**Resultado esperado:** um alerta de nível 14 para a mudança `0 → 1`. A volta (`1 → 0`) também gera um 15457,
mas não dispara a regra.

## Falsos positivos

Pouquíssimos. Se alguma rotina legítima depende do `xp_cmdshell`, o recomendado é **reescrever a rotina**
(SQL Agent com proxy, SSIS ou PowerShell agendado) em vez de manter a opção ligada.

## Resposta

1. Quem executou? Veja no SQL Server o login (`sys.dm_exec_sessions`, auditoria do SQL ou o log de erros).
2. O `xp_cmdshell` foi **usado** depois de habilitado? Procure processos `cmd.exe`/`powershell.exe` filhos do
   `sqlservr.exe` (Sysmon evento 1).
3. Desabilite a opção, troque a senha do login usado e revise as permissões de `sysadmin`.

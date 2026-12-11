---
title: "Novo serviço instalado"
plataforma: Windows
fonte: "System evento 7045"
tatica: Persistência
mitre: [T1543.003, T1569.002]
severidade: Média
teste: Produção
resumo: "Instalação de serviço do Windows, usada para persistência e pela execução remota no estilo PsExec."
---

## O que detecta

A instalação de um **novo serviço** no Windows (evento 7045 do log System, gerado pelo Service Control Manager).

## Por que importa

Serviços rodam como **SYSTEM** e iniciam com a máquina. Por isso são usados para:

- **persistência** de malware;
- **execução remota**: PsExec, `impacket-psexec`, `smbexec` e o *jump* do Cobalt Strike criam um serviço
  temporário na máquina alvo;
- **carregar drivers vulneráveis** (BYOVD) para desligar o antivírus ou o EDR.

## Log necessário

Nenhuma configuração extra: o evento 7045 vem habilitado por padrão no log **System**. No Wazuh, o canal
`System` já é coletado pela configuração padrão do agente.

## Regra Sigma

```yaml
title: Novo serviço instalado
id: 1a2d8ead-1f2f-406e-aac6-8dcd485ead55
status: experimental
description: Detecta a instalação de novos serviços no Windows (evento 7045)
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.persistence
  - attack.t1543.003
  - attack.execution
  - attack.t1569.002
logsource:
  product: windows
  service: system
detection:
  selection:
    Provider_Name: 'Service Control Manager'
    EventID: 7045
  condition: selection
falsepositives:
  - Instalação e atualização de softwares e drivers
level: medium
```

## Regra Wazuh

```xml
<group name="local,windows,persistence,">
  <rule id="100130" level="8">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^7045$</field>
    <description>Serviço instalado: $(win.eventdata.serviceName) - $(win.eventdata.imagePath)</description>
    <mitre>
      <id>T1543.003</id>
    </mitre>
  </rule>

  <rule id="100131" level="12">
    <if_sid>100130</if_sid>
    <field name="win.eventdata.imagePath" type="pcre2">(?i)(\\\\temp\\\\|\\\\appdata\\\\|\\\\users\\\\public\\\\|\\\\programdata\\\\|cmd(\.exe)?\s+/c|powershell|%comspec%|127\.0\.0\.1|\\\\admin\$)</field>
    <description>Serviço instalado com caminho suspeito: $(win.eventdata.serviceName) - $(win.eventdata.imagePath)</description>
    <mitre>
      <id>T1569.002</id>
    </mitre>
  </rule>
</group>
```

A primeira regra registra **todo** serviço novo, com nível médio. A segunda sobe para nível 12 quando o caminho
tem cara de ataque: pasta temporária, `cmd /c`, PowerShell ou compartilhamento `ADMIN$`, padrões típicos de
PsExec e similares.

## Como testar

**Seguro em produção.** O serviço é criado parado, aponta para um `echo` e é removido na sequência.

Em um prompt **como administrador**:

```bat
sc.exe create TESTE-DETECCAO binPath= "C:\Windows\System32\cmd.exe /c echo teste" start= demand
sc.exe delete TESTE-DETECCAO
```

O espaço depois de `binPath=` e `start=` é obrigatório.

**Resultado esperado:** um alerta da regra 100131 (nível 12), porque o caminho contém `cmd.exe /c`.

## Falsos positivos

Atualizações de antivírus, drivers de impressora, agentes de backup e ferramentas de acesso remoto instalam
serviços. Crie exceções pelo **caminho exato** do binário (`ImagePath`) de softwares conhecidos.

## Resposta

1. Veja o `ImagePath` e o `AccountName` (normalmente `LocalSystem`).
2. Procure um **logon de rede** (evento 4624, tipo 3) na mesma máquina logo antes. Se existir, foi execução
   remota: identifique a máquina e o usuário de origem.
3. Serviço com nome aleatório (ex.: `BTOBTO`, `abcdEFGH`) e `cmd /c` no caminho é praticamente certeza de
   PsExec, Impacket ou Cobalt Strike. Trate como incidente.

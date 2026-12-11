---
title: "Tarefa agendada criada"
plataforma: Windows
fonte: "Security evento 4698"
tatica: Persistência
mitre: [T1053.005]
severidade: Média
teste: Produção
resumo: "Criação de tarefa agendada, um dos mecanismos de persistência mais usados por malware e operadores de ransomware."
---

## O que detecta

A criação de qualquer **tarefa agendada** no Windows, seja pelo `schtasks.exe`, pelo PowerShell
(`Register-ScheduledTask`), pela GUI ou remotamente.

## Por que importa

Uma tarefa agendada permite que o atacante **volte a executar código** depois de um reinício, com privilégio de
SYSTEM e em horários definidos. Também é usada para **execução remota**: `schtasks /create /s SERVIDOR …`
roda comandos em outra máquina, o que é movimentação lateral.

## Log necessário

- GPO: *Configuração do Computador → Políticas → Configurações do Windows → Configurações de Segurança →
  Configuração Avançada de Política de Auditoria → Acesso a Objetos →* **Auditar Outros Eventos de Acesso a
  Objetos** = Êxito.
- Confira com: `auditpol /get /subcategory:"Outros eventos de acesso a objetos"` (em sistema em inglês:
  `"Other Object Access Events"`).

## Regra Sigma

```yaml
title: Tarefa agendada criada
id: f275afd2-1fb5-4910-b2e9-6b0ff1fc43db
status: experimental
description: Detecta a criação de tarefas agendadas no Windows (evento 4698)
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.persistence
  - attack.execution
  - attack.t1053.005
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4698
  filter_microsoft:
    TaskName|startswith: '\Microsoft\'
  condition: selection and not filter_microsoft
falsepositives:
  - Instalação e atualização de softwares legítimos
  - Tarefas criadas por administradores e GPO
level: medium
```

## Regra Wazuh

```xml
<group name="local,windows,persistence,">
  <rule id="100120" level="8">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4698$</field>
    <field name="win.eventdata.taskName" negate="yes" type="pcre2">^\\\\Microsoft\\\\</field>
    <description>Tarefa agendada criada: $(win.eventdata.taskName) por $(win.eventdata.subjectUserName)</description>
    <mitre>
      <id>T1053.005</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Seguro em produção.** A tarefa criada só executa um `echo` e é apagada em seguida.

Em um prompt **como administrador**:

```bat
schtasks /create /tn "TESTE-DETECCAO" /tr "cmd.exe /c echo teste" /sc once /st 23:59 /f
schtasks /delete /tn "TESTE-DETECCAO" /f
```

**Resultado esperado:** um alerta de nível 8 com `TaskName: \TESTE-DETECCAO`. A exclusão gera o evento 4699,
que você pode usar para outra regra.

## Falsos positivos

Instaladores (Google Update, Adobe, Teams), ferramentas de gestão e GPOs criam tarefas com frequência. Monte
uma lista de tarefas conhecidas e filtre pelo **nome exato** e pelo **comando** da tarefa (está no campo
`TaskContent`, em XML), não só pelo nome.

## Resposta

1. Leia o `TaskContent`: qual comando a tarefa roda e com qual usuário?
2. Sinais fortes de malícia: binário em `%TEMP%`, `%APPDATA%`, `C:\Users\Public` ou `C:\ProgramData`;
   PowerShell codificado; `rundll32`/`regsvr32` com caminho estranho; tarefa criada remotamente.
3. Se for malicioso: desabilite a tarefa, colete o binário para análise e procure a mesma tarefa em outras máquinas.

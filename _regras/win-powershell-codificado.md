---
title: "PowerShell executado com comando codificado (-EncodedCommand)"
plataforma: Windows
fonte: "Sysmon evento 1 (criação de processo)"
tatica: Execução
mitre: [T1059.001, T1027]
severidade: Média
teste: Produção
resumo: "PowerShell recebendo o script em Base64, técnica usada para esconder o comando real de quem lê o log."
---

## O que detecta

Execuções do `powershell.exe` ou `pwsh.exe` com o parâmetro `-EncodedCommand` ou uma de suas abreviações
(`-enc`, `-ec`, `-e`). Esse parâmetro recebe o script em **Base64 (UTF-16LE)**.

## Por que importa

Administradores raramente precisam disso no dia a dia. Já para malware é ótimo: o comando real não aparece em
texto claro na linha de comando, e aspas e caracteres especiais deixam de ser um problema. Downloaders,
macros maliciosas e frameworks de C2 usam essa técnica o tempo todo.

## Log necessário

- **Sysmon** instalado, com o evento 1 (*Process Create*) ativo. Qualquer configuração base, como a
  [SwiftOnSecurity](https://github.com/SwiftOnSecurity/sysmon-config), já cobre.
- Alternativa sem Sysmon: evento **4688** do Security, com a GPO *"Incluir linha de comando nos eventos de
  criação de processo"* habilitada.
- No Wazuh, o agente precisa coletar o canal `Microsoft-Windows-Sysmon/Operational`.

## Regra Sigma

```yaml
title: PowerShell com comando codificado
id: 272ce8fa-91a9-411f-a86c-8e069a7782fb
status: experimental
description: Detecta PowerShell executado com -EncodedCommand ou suas abreviações
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.execution
  - attack.t1059.001
  - attack.stealth
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
  selection_cli:
    CommandLine|re: '(?i)\s[-/](e|ec|en[a-z]*)\s'
  condition: all of selection_*
falsepositives:
  - Scripts de gerenciamento (SCCM/Intune, ferramentas de backup) que usam -EncodedCommand
level: medium
```

## Regra Wazuh

```xml
<group name="local,windows,powershell,">
  <rule id="100110" level="10">
    <if_group>sysmon_event1</if_group>
    <field name="win.eventdata.image" type="pcre2">(?i)\\\\(powershell|pwsh)\.exe$</field>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)\s[-/](e|ec|en[a-z]*)\s</field>
    <description>PowerShell com comando codificado: $(win.eventdata.commandLine)</description>
    <mitre>
      <id>T1059.001</id>
      <id>T1027</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Seguro em produção.** O comando abaixo só executa `whoami`, codificado em Base64.

Numa estação de teste com Sysmon, abra o `cmd` e rode:

```bat
powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
```

Para gerar o Base64 de outro comando inofensivo:

```powershell
[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('whoami'))
```

**Resultado esperado:** o comando mostra o usuário logado e, em até 1 minuto, aparece um alerta de nível 10
com a linha de comando completa.

Campos principais do evento gerado:

```text
EventID: 1
Image: C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
CommandLine: powershell.exe -NoProfile -EncodedCommand dwBoAG8AYQBtAGkA
ParentImage: C:\Windows\System32\cmd.exe
```

## Falsos positivos

- Agentes de gerenciamento (SCCM, Intune, alguns softwares de backup ou inventário).

Crie exceções pelo **processo pai** e pelo **hash do script**, nunca pelo usuário. Um atacante que roube aquela
conta herdaria a exceção.

## Resposta

1. Decodifique o comando: `[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('<base64>'))`.
2. Veja o **processo pai**: `winword.exe`, `excel.exe`, `outlook.exe` ou `wscript.exe` como pai é forte indício de phishing.
3. Procure conexões de rede do mesmo processo (Sysmon evento 3) e arquivos criados (evento 11).
4. Se o conteúdo for malicioso, isole a máquina e siga o playbook de malware.

---
title: "Acesso suspeito à memória do LSASS"
plataforma: Windows
fonte: "Sysmon evento 10 (acesso a processo)"
tatica: Acesso a Credenciais
mitre: [T1003.001]
severidade: Crítica
teste: Laboratório
resumo: "Processo abrindo o lsass.exe com permissão de leitura de memória, sinal clássico de roubo de credenciais (Mimikatz, procdump)."
---

## O que detecta

Um processo abrindo o `lsass.exe` com permissões de **leitura de memória** (`PROCESS_VM_READ`), o primeiro
passo para fazer *dump* das credenciais guardadas nele.

## Por que importa

O **LSASS** guarda na memória hashes NTLM, tickets Kerberos e, em alguns casos, senhas de quem fez logon na
máquina. Com esse dump o atacante faz **pass-the-hash** e se move pela rede. É uma das etapas mais comuns em
ataques de ransomware.

Ferramentas que fazem isso: Mimikatz, `procdump -ma lsass.exe`, `rundll32 comsvcs.dll MiniDump`, Task
Manager ("Criar arquivo de despejo"), nanodump, entre outras.

## Log necessário

Sysmon com o **evento 10** configurado para o `lsass.exe`. Exemplo de trecho de configuração:

```xml
<RuleGroup name="" groupRelation="or">
  <ProcessAccess onmatch="include">
    <TargetImage condition="end with">lsass.exe</TargetImage>
  </ProcessAccess>
</RuleGroup>
```

Habilite também o **LSA Protection (RunAsPPL)** e o **Credential Guard**, que dificultam o ataque.

## Regra Sigma

```yaml
title: Acesso suspeito à memória do LSASS
id: 999e25ef-1b87-4aa5-ab85-872811144661
status: experimental
description: Detecta processos abrindo o lsass.exe com permissões de leitura de memória
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1003.001
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\lsass.exe'
    GrantedAccess|contains:
      - '0x1010'
      - '0x1410'
      - '0x1438'
      - '0x143a'
      - '0x1fffff'
  filter_system:
    SourceImage|startswith:
      - 'C:\Windows\System32\'
      - 'C:\Program Files\Windows Defender\'
      - 'C:\ProgramData\Microsoft\Windows Defender\'
  filter_taskmgr:
    SourceImage|endswith: '\taskmgr.exe'
  condition: selection and not filter_system or selection and filter_taskmgr
falsepositives:
  - Antivírus e EDR de terceiros
  - Ferramentas de backup ou monitoramento que leem processos
level: critical
```

O `taskmgr.exe` fica em `System32`, mas é usado para dump manual. Por isso ele volta para a detecção mesmo
estando nessa pasta.

## Regra Wazuh

```xml
<group name="local,windows,credential_access,">
  <rule id="100150" level="14">
    <if_group>sysmon_event_10</if_group>
    <field name="win.eventdata.targetImage" type="pcre2">(?i)\\\\lsass\.exe$</field>
    <field name="win.eventdata.grantedAccess" type="pcre2">(?i)^0x(1010|1410|1438|143a|1fffff)$</field>
    <field name="win.eventdata.sourceImage" negate="yes" type="pcre2">(?i)^c:\\\\(windows\\\\system32\\\\(?!taskmgr\.exe)|program files\\\\windows defender\\\\|programdata\\\\microsoft\\\\windows defender\\\\)</field>
    <description>Possível dump do LSASS por $(win.eventdata.sourceImage) (acesso $(win.eventdata.grantedAccess))</description>
    <mitre>
      <id>T1003.001</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Somente em laboratório.** Um dump real do LSASS contém credenciais verdadeiras de quem fez logon na máquina.
Nunca faça em produção, e apague o arquivo depois do teste.

Numa VM de laboratório, como administrador, com o
[ProcDump](https://learn.microsoft.com/sysinternals/downloads/procdump) da Microsoft:

```bat
procdump.exe -accepteula -ma lsass.exe C:\Temp\teste.dmp
del C:\Temp\teste.dmp
```

Se o antivírus bloquear o `procdump`, **ótimo**: anote isso, porque também é uma detecção. Para testar só o
SIEM, faça uma exceção temporária na VM de laboratório.

**Resultado esperado:** um alerta de nível 14 com `SourceImage` apontando para o `procdump.exe`.

## Falsos positivos

EDRs e antivírus de terceiros, e algumas ferramentas de monitoramento. Faça exceções pelo **caminho completo e
assinatura** do binário do fornecedor, nunca por nome de arquivo.

## Resposta

1. **Isole a máquina.** Assuma que as credenciais de quem fez logon nela foram roubadas.
2. Liste os usuários com sessão na máquina (evento 4624) nas últimas horas e **troque as senhas**, começando
   pelas contas administrativas.
3. Procure o arquivo de dump (`*.dmp`) e o binário que o gerou.
4. Procure uso dessas credenciais em outras máquinas: logons de rede (4624 tipo 3) a partir dessa máquina.

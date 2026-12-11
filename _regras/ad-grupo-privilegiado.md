---
title: "Usuário adicionado a grupo privilegiado do domínio"
plataforma: Active Directory
fonte: "Security eventos 4728, 4732, 4756 (controladores de domínio)"
tatica: Persistência
mitre: [T1098, T1078.002]
severidade: Alta
teste: Produção
resumo: "Inclusão de conta em Domain Admins, Enterprise Admins, Administrators e outros grupos de alto privilégio."
---

## O que detecta

A inclusão de um membro em grupos que dão controle sobre o domínio:

| Grupo | SID |
|---|---|
| Domain Admins (Admins. do domínio) | `...-512` |
| Schema Admins | `...-518` |
| Enterprise Admins | `...-519` |
| Administrators (Administradores) | `S-1-5-32-544` |
| Account Operators | `S-1-5-32-548` |
| Server Operators | `S-1-5-32-549` |
| Backup Operators | `S-1-5-32-551` |

A regra usa o **SID** do grupo, e não o nome, porque o nome muda com o idioma do AD ("Domain Admins" ×
"Admins. do domínio") e pode ser renomeado.

## Por que importa

Depois de conseguir privilégio, o atacante costuma **criar ou promover uma conta própria** para garantir
acesso. Em ambiente maduro, mudanças nesses grupos são raras e passam por aprovação, então qualquer evento
precisa ter um chamado correspondente.

## Log necessário

- GPO nos **controladores de domínio**: *Configuração Avançada de Política de Auditoria → Gerenciamento de
  Conta →* **Auditar Gerenciamento de Grupos de Segurança** = Êxito.
- Eventos: **4728** (grupo global), **4732** (grupo local de domínio, como Administrators) e **4756** (grupo universal).

## Regra Sigma

```yaml
title: Membro adicionado a grupo privilegiado do domínio
id: cf425913-d6b6-4a6f-a673-c751c319f2ab
status: experimental
description: Detecta inclusão de membros em grupos privilegiados do AD pelo SID do grupo
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1098
logsource:
  product: windows
  service: security
detection:
  selection_evento:
    EventID:
      - 4728
      - 4732
      - 4756
  selection_dominio:
    TargetSid|endswith:
      - '-512'
      - '-518'
      - '-519'
  selection_builtin:
    TargetSid:
      - 'S-1-5-32-544'
      - 'S-1-5-32-548'
      - 'S-1-5-32-549'
      - 'S-1-5-32-551'
  condition: selection_evento and (selection_dominio or selection_builtin)
falsepositives:
  - Mudanças administrativas aprovadas
level: high
```

## Regra Wazuh

```xml
<group name="local,windows,active_directory,">
  <rule id="100210" level="12">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4728$|^4732$|^4756$</field>
    <field name="win.eventdata.targetSid" type="pcre2">(-512|-518|-519)$|^S-1-5-32-(544|548|549|551)$</field>
    <description>$(win.eventdata.memberName) adicionado ao grupo privilegiado $(win.eventdata.targetUserName) por $(win.eventdata.subjectUserName)</description>
    <mitre>
      <id>T1098</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Seguro em produção, com aprovação.** Mesmo que por segundos, uma conta **vai** ganhar privilégio. Faça numa
janela de mudança aprovada, usando uma conta de teste **desabilitada**.

No PowerShell de um administrador do domínio:

```powershell
New-ADUser -Name "teste.deteccao" -Enabled $false
Add-ADGroupMember -Identity "Backup Operators" -Members "teste.deteccao"
Remove-ADGroupMember -Identity "Backup Operators" -Members "teste.deteccao" -Confirm:$false
Remove-ADUser -Identity "teste.deteccao" -Confirm:$false
```

O teste usa *Backup Operators* por ser menos sensível que *Domain Admins*, mas a regra cobre os dois do mesmo
jeito. Se o AD estiver em português, o nome do grupo é **"Operadores de cópia"**.

**Resultado esperado:** um alerta de nível 12 (evento 4732), mostrando quem adicionou e quem foi adicionado.

## Falsos positivos

Mudanças legítimas feitas pela equipe de infraestrutura. Em vez de criar exceção, **integre com o processo de
mudança**: todo alerta deve ser conferido contra um chamado aprovado.

## Resposta

1. Existe chamado aprovado para essa mudança? Se não, **remova a conta do grupo imediatamente**.
2. Verifique a conta que fez a alteração (`SubjectUserName`): ela foi comprometida? De qual máquina veio o logon?
3. Revise o que a conta promovida fez enquanto teve o privilégio (logons, GPOs alteradas, novos usuários).

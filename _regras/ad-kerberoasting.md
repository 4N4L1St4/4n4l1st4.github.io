---
title: "Kerberoasting: ticket de serviço solicitado com criptografia RC4"
plataforma: Active Directory
fonte: "Security evento 4769 (controladores de domínio)"
tatica: Acesso a Credenciais
mitre: [T1558.003]
severidade: Alta
teste: Produção
resumo: "Pedido de ticket de serviço Kerberos com RC4, que permite quebrar offline a senha de contas de serviço."
---

## O que detecta

Pedidos de **ticket de serviço** Kerberos (TGS, evento **4769**) com criptografia **RC4** (`0x17`) para
contas de usuário que têm SPN, ou seja, contas de serviço.

## Por que importa

Qualquer usuário do domínio pode pedir um ticket para qualquer serviço. Esse ticket é cifrado com a senha da
conta de serviço. No **Kerberoasting**, o atacante pede tickets para todas as contas de serviço e tenta
**quebrar a senha offline**, sem gerar nenhuma falha de logon. Contas de serviço costumam ter senha antiga,
fraca e privilégio alto.

As ferramentas (Rubeus, `impacket-GetUserSPNs`) pedem **RC4** porque é muito mais rápido de quebrar que AES.
Num domínio moderno, quase todo ticket legítimo usa AES (`0x12`).

## Log necessário

- GPO nos **controladores de domínio**: *Logon de Conta →* **Auditar Operações de Tíquete de Serviço Kerberos** = Êxito.
- Gera bastante volume: envie ao SIEM só o 4769, ou filtre no agente.

## Regra Sigma

```yaml
title: Kerberoasting - ticket de serviço com RC4
id: 937fde8c-6997-49fc-b1d7-f147ba494ef8
status: experimental
description: Detecta tickets de serviço Kerberos solicitados com RC4 para contas de usuário
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1558.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: '0x17'
    Status: '0x0'
  filter_maquina:
    ServiceName|endswith: '$'
  filter_krbtgt:
    ServiceName: 'krbtgt'
  condition: selection and not 1 of filter_*
falsepositives:
  - Sistemas legados que só suportam RC4
level: high
```

## Regra Wazuh

```xml
<group name="local,windows,active_directory,">
  <rule id="100220" level="12">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4769$</field>
    <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
    <field name="win.eventdata.status">^0x0$</field>
    <field name="win.eventdata.serviceName" negate="yes" type="pcre2">(?i)(\$$|^krbtgt$)</field>
    <description>Possível Kerberoasting: ticket RC4 para $(win.eventdata.serviceName) pedido por $(win.eventdata.targetUserName) de $(win.eventdata.ipAddress)</description>
    <mitre>
      <id>T1558.003</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Seguro em produção.** O teste usa uma **conta isca** (*honeypot*) criada só para isso. Ela pode ficar no
domínio depois: ninguém tem motivo legítimo para pedir ticket para ela, então qualquer pedido futuro é suspeito.

1. Crie a conta isca com SPN e RC4 habilitado (administrador do domínio):

   ```powershell
   $senha = Read-Host -AsSecureString "Senha longa e aleatória"
   New-ADUser -Name "svc_isca_sql" -AccountPassword $senha -Enabled $true -PasswordNeverExpires $true
   Set-ADUser -Identity "svc_isca_sql" -ServicePrincipalNames @{Add="MSSQLSvc/isca-sql.dominio.local:1433"}
   Set-ADUser -Identity "svc_isca_sql" -Replace @{'msDS-SupportedEncryptionTypes'=4}
   ```

   O valor `4` em `msDS-SupportedEncryptionTypes` significa "somente RC4". Use uma senha **longa e aleatória**:
   a conta nunca será usada para logon.

2. De uma estação do domínio, com um usuário comum, peça o ticket:

   ```powershell
   Add-Type -AssemblyName System.IdentityModel
   New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList "MSSQLSvc/isca-sql.dominio.local:1433"
   klist
   ```

**Resultado esperado:** o `klist` mostra o ticket com `KerbTicket Encryption Type: RSADSI RC4-HMAC(NT)` e o
SIEM gera um alerta de nível 12 com o usuário e o IP que pediram.

> Se no seu domínio o RC4 já estiver desabilitado (recomendado), o ticket não será emitido e o teste vai
> falhar. Nesse caso, o ambiente já está protegido contra a forma mais fácil do ataque.
{: .prompt-tip }

## Falsos positivos

Aplicações legadas que só falam RC4. Liste essas contas de serviço e **migre-as para AES**: elas são exatamente
o que o atacante procura.

## Resposta

1. Um usuário pedindo tickets RC4 para **várias** contas de serviço em poucos minutos é Kerberoasting quase certo.
2. Identifique a máquina de origem (`IpAddress`) e o processo que fez as consultas.
3. **Troque a senha** das contas de serviço envolvidas por senhas longas (25+ caracteres) ou migre para **gMSA**.
4. Desabilite RC4 no domínio onde for possível.

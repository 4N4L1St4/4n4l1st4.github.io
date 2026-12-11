---
title: "DCSync: replicação do AD solicitada por conta que não é controlador de domínio"
plataforma: Active Directory
fonte: "Security evento 4662 (controladores de domínio)"
tatica: Acesso a Credenciais
mitre: [T1003.006]
severidade: Crítica
teste: Laboratório
resumo: "Conta comum usando o protocolo de replicação para baixar os hashes de todas as senhas do domínio."
---

## O que detecta

Uma conta que **não é um controlador de domínio** pedindo os direitos de **replicação de diretório**
(*DS-Replication-Get-Changes* e *DS-Replication-Get-Changes-All*).

## Por que importa

No **DCSync** (Mimikatz `lsadump::dcsync`, `impacket-secretsdump`) o atacante finge ser um controlador de
domínio e pede ao DC verdadeiro os **hashes de todas as contas**, inclusive a `krbtgt`. Com isso ele consegue
criar *Golden Tickets* e controlar o domínio por tempo indeterminado. Não precisa encostar no DC: basta uma
conta com o direito de replicação.

## Log necessário

1. GPO nos DCs: *Acesso DS →* **Auditar Acesso ao Serviço de Diretório** = Êxito.
2. **SACL na raiz do domínio** (passo que costuma ser esquecido): em *Usuários e Computadores do AD → raiz do
   domínio → Propriedades → Segurança → Avançado → Auditoria*, adicione **Everyone** (Todos), tipo **Êxito**,
   com as permissões *Replicating Directory Changes* e *Replicating Directory Changes All*.

GUIDs que aparecem no evento:

| GUID | Direito |
|---|---|
| `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes |
| `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2` | DS-Replication-Get-Changes-All |
| `89e95b76-444d-4c62-991a-0facbeda640c` | DS-Replication-Get-Changes-In-Filtered-Set |

## Regra Sigma

```yaml
title: DCSync por conta que não é controlador de domínio
id: b72832ff-4213-4fee-b535-09bdc2ed650d
status: experimental
description: Detecta pedido de replicação do AD feito por conta de usuário
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1003.006
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4662
    Properties|contains:
      - '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
      - '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
      - '89e95b76-444d-4c62-991a-0facbeda640c'
  filter_dc:
    SubjectUserName|endswith: '$'
  condition: selection and not filter_dc
falsepositives:
  - Azure AD Connect / Entra Connect (conta MSOL_ ou Sync_)
  - Ferramentas de backup ou auditoria do AD
level: critical
```

## Regra Wazuh

```xml
<group name="local,windows,active_directory,">
  <rule id="100230" level="15">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4662$</field>
    <field name="win.eventdata.properties" type="pcre2">(?i)1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c</field>
    <field name="win.eventdata.subjectUserName" negate="yes" type="pcre2">\$$</field>
    <description>Possível DCSync: replicação do AD solicitada por $(win.eventdata.subjectUserName)</description>
    <mitre>
      <id>T1003.006</id>
    </mitre>
  </rule>
</group>
```

Inclua a conta do **Entra Connect** (`MSOL_xxxx` ou `Sync_xxxx`) numa exceção com `negate`, depois de confirmar
que ela só aparece vinda do servidor de sincronização.

## Como testar

**Somente em laboratório.** O teste extrai hashes reais de senha. Num domínio de laboratório, com uma conta de
Domain Admin e o Impacket instalado numa máquina Linux:

```bash
impacket-secretsdump 'LAB/admin.lab:SenhaDoLab@192.168.56.10' -just-dc-user krbtgt
```

**Resultado esperado:** o comando mostra o hash da `krbtgt` e o SIEM gera um alerta de nível 15 com
`SubjectUserName: admin.lab`.

Para validar só a configuração de auditoria em produção, **sem atacar**: confira se o Entra Connect, que faz
replicação legítima, gera o evento 4662 com esses GUIDs. Se gerar, a auditoria e a SACL estão corretas.

## Falsos positivos

Entra Connect e algumas ferramentas de backup ou auditoria do AD. Todas devem ser exceções por **conta + IP de
origem**.

## Resposta

Trate como **comprometimento total do domínio**:

1. Identifique a conta e a máquina de origem e isole a máquina.
2. Descubra como essa conta ganhou o direito de replicação (veja as permissões na raiz do domínio).
3. Troque a senha da `krbtgt` **duas vezes**, com intervalo entre as trocas, e das contas administrativas.
4. Acione o plano de resposta a incidentes completo.

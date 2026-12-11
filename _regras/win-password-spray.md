---
title: "Password spray: falhas de logon em várias contas a partir da mesma origem"
plataforma: Windows
fonte: "Security evento 4625"
tatica: Acesso a Credenciais
mitre: [T1110.003]
severidade: Alta
teste: Produção
resumo: "Uma mesma origem errando a senha de muitos usuários diferentes em pouco tempo: o atacante testa uma senha comum contra várias contas."
---

## O que detecta

Uma mesma origem gerando falhas de logon (**4625**) para **muitos usuários diferentes** em pouco tempo.

## Por que importa

Na **força bruta** clássica, o atacante tenta muitas senhas em **uma** conta, e o bloqueio de conta resolve.
No **password spray**, ele tenta **uma** senha comum (`Empresa@2026`, `Verao2026!`) em **muitas** contas. Fica
abaixo do limite de bloqueio de cada conta e passa despercebido por regras que olham conta por conta.

## Log necessário

- GPO: *Configuração Avançada de Política de Auditoria → Logon/Logoff →* **Auditar Logon** = Êxito e Falha.
- Colete o log Security dos **controladores de domínio** e dos servidores expostos (RDP, VPN, OWA).

## Regra Sigma

A regra base seleciona as falhas. A correlação conta quantos usuários diferentes falharam a partir da mesma origem.

```yaml
title: Falha de logon do Windows
id: a19b2caf-d668-4e24-9d0a-4fd1bd942d51
name: falha_logon_windows
status: experimental
description: Falhas de logon por usuário ou senha inválidos
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1110.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    Status:
      - '0xc000006d'
      - '0xc000006a'
      - '0xc0000064'
  condition: selection
level: low
---
title: Password spray a partir da mesma origem
id: 12c0c6ee-2b1c-49ba-829a-6cdf367f08f1
status: experimental
author: 4n4l1st4
date: 2026-12-10
correlation:
  type: value_count
  rules:
    - falha_logon_windows
  group-by:
    - IpAddress
  timespan: 10m
  condition:
    field: TargetUserName
    gte: 10
falsepositives:
  - Servidor de terminal ou proxy onde muitos usuários erram a senha pelo mesmo IP
level: high
```

## Regra Wazuh

```xml
<group name="local,windows,authentication_failures,">
  <rule id="100160" level="3">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^4625$</field>
    <description>Falha de logon: $(win.eventdata.targetUserName) a partir de $(win.eventdata.ipAddress)</description>
  </rule>

  <rule id="100161" level="12" frequency="10" timeframe="600">
    <if_matched_sid>100160</if_matched_sid>
    <same_field>win.eventdata.ipAddress</same_field>
    <different_field>win.eventdata.targetUserName</different_field>
    <description>Possível password spray: 10+ usuários diferentes com falha de logon a partir de $(win.eventdata.ipAddress)</description>
    <mitre>
      <id>T1110.003</id>
    </mitre>
  </rule>
</group>
```

## Como testar

**Seguro em produção**, desde que use **usuários que não existem**: assim nenhuma conta real é bloqueada.

De uma estação de teste do domínio, no `cmd`:

```bat
for /L %i in (1,1,12) do net use \\SERVIDOR\IPC$ /user:DOMINIO\teste_spray_%i SenhaErrada123 & net use \\SERVIDOR\IPC$ /delete /y
```

Troque `SERVIDOR` por um servidor ou controlador de domínio e `DOMINIO` pelo nome do domínio. Cada repetição
gera um 4625 com um usuário diferente vindo do mesmo IP.

**Resultado esperado:** doze alertas de nível 3 e **um alerta de nível 12** quando o décimo usuário diferente
falhar.

## Falsos positivos

- Servidores de terminal (RDS/Citrix), proxies e NAT: muitos usuários reais atrás do mesmo IP.
- Aplicações com senha de serviço expirada tentando várias contas.

Ajuste o limite (`frequency`) olhando o histórico e crie exceções pelo **IP de origem**, não por usuário.

## Resposta

1. Identifique a origem: interna (máquina comprometida) ou externa (VPN, OWA, RDP exposto)?
2. Procure **logon com sucesso** (4624) a partir do mesmo IP **depois** das falhas: se existir, a senha comum
   funcionou. Troque a senha da conta afetada e revise o que ela acessou.
3. Bloqueie a origem no firewall e no VPN.
4. Reforce: MFA nos acessos externos e lista de senhas proibidas (Azure AD Password Protection ou equivalente).

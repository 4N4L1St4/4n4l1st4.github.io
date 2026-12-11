---
title: "SSH: login com sucesso depois de várias falhas"
plataforma: Linux
fonte: "auth.log / secure (sshd)"
tatica: Acesso a Credenciais
mitre: [T1110.001, T1021.004]
severidade: Alta
teste: Produção
resumo: "Várias senhas erradas seguidas de uma certa, vindas do mesmo IP: a força bruta pode ter funcionado."
---

## O que detecta

Um **login SSH bem-sucedido** vindo de um IP que, minutos antes, gerou **várias falhas de autenticação**.

## Por que importa

Alertar a cada força bruta contra SSH exposto na internet gera centenas de alertas por dia, e quase todos são
robôs que nunca vão acertar. O que importa é **quando um deles acerta**. Essa regra transforma um ruído
constante em um alerta raro e muito relevante.

## Log necessário

O log padrão do `sshd`, sem configuração extra:

- Debian/Ubuntu: `/var/log/auth.log`
- RHEL/Rocky/Alma: `/var/log/secure`
- Sistemas só com journald: configure o agente para ler o journal ou instale o `rsyslog`.

No `sshd_config`, mantenha `LogLevel INFO` (o padrão) ou `VERBOSE`.

## Regra Sigma

```yaml
title: Falha de autenticação SSH
id: bd8a7811-10d4-4cc9-89d2-3fd034b70264
name: falha_ssh
status: experimental
description: Falha de senha no sshd
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.t1110.001
logsource:
  product: linux
  service: sshd
detection:
  keywords:
    - 'Failed password for'
  condition: keywords
level: low
---
title: Login SSH aceito
id: d37b3def-5179-460d-9da3-fac3de409d40
name: sucesso_ssh
status: experimental
description: Login aceito pelo sshd
author: 4n4l1st4
date: 2026-12-10
logsource:
  product: linux
  service: sshd
detection:
  keywords:
    - 'Accepted password for'
    - 'Accepted publickey for'
  condition: keywords
level: informational
---
title: SSH com sucesso depois de várias falhas
id: 1c353eed-22a5-41d8-842b-62a49f16fe41
status: experimental
author: 4n4l1st4
date: 2026-12-10
correlation:
  type: temporal_ordered
  rules:
    - falha_ssh
    - sucesso_ssh
  group-by:
    - src_ip
  timespan: 10m
falsepositives:
  - Usuário que esqueceu a senha e acertou depois de algumas tentativas
level: high
```

Correlações por texto livre (`keywords`) dependem de o SIEM extrair o IP de origem (`src_ip`) do log do sshd.

## Regra Wazuh

```xml
<group name="local,sshd,authentication_success,">
  <rule id="100310" level="12" timeframe="600">
    <if_sid>5715</if_sid>
    <if_matched_sid>5760</if_matched_sid>
    <same_srcip />
    <description>SSH: login de $(dstuser) aceito vindo de $(srcip) depois de falhas de senha</description>
    <mitre>
      <id>T1110.001</id>
      <id>T1021.004</id>
    </mitre>
  </rule>
</group>
```

A regra nativa **5715** é o login aceito e a **5760** é a falha de senha. A nossa dispara quando um 5715
acontece depois de um 5760 do mesmo IP nos últimos 10 minutos.

## Como testar

**Seguro em produção.** Use uma **conta de teste** e um servidor de teste ou homologação.

Numa máquina cliente:

```bash
# 3 tentativas com senha errada (digite qualquer coisa quando pedir a senha)
for i in 1 2 3; do ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no teste@SERVIDOR exit; done
# agora com a senha certa
ssh -o PreferredAuthentications=password -o PubkeyAuthentication=no teste@SERVIDOR exit
```

**Resultado esperado:** três alertas nativos de falha e um alerta de nível 12 da regra 100310, com o IP do
cliente e o usuário `teste`.

## Falsos positivos

Usuário que errou a senha e acertou em seguida. Isso é comum, mas o alerta é barato de verificar: basta uma
confirmação rápida com a pessoa. Para servidores expostos à internet, o melhor ajuste é outro: **desabilite login
por senha** (`PasswordAuthentication no`) e use só chaves.

## Resposta

1. O IP de origem é interno ou externo? Se externo, de onde? Consulte a reputação.
2. Confirme com o dono da conta se foi ele.
3. Se não foi: derrube a sessão (`pkill -KILL -u usuario`), troque a senha, revise `~/.ssh/authorized_keys`,
   `crontab -l` e o histórico do shell, e procure novos usuários e serviços criados.

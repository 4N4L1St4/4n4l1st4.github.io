---
title: "Varredura de portas bloqueada pelo firewall"
plataforma: Firewall
fonte: "Log de tráfego do firewall (exemplo: FortiGate)"
tatica: Descoberta
mitre: [T1046]
severidade: Média
teste: Produção
resumo: "Uma origem com conexões negadas em muitas portas diferentes em poucos segundos: alguém mapeando serviços na rede."
---

## O que detecta

Um mesmo IP de origem com **conexões negadas** pelo firewall para **muitas portas de destino diferentes** em
pouco tempo.

## Por que importa

Antes de atacar um serviço, o atacante descobre **o que está aberto**. Vindo da internet, isso é ruído de fundo.
Vindo da **rede interna**, é muito mais grave: uma estação fazendo varredura costuma ser malware se espalhando
ou um invasor fazendo **reconhecimento para movimentação lateral**. Por isso a regra separa os dois casos.

## Log necessário

Log de **tráfego negado** do firewall enviado ao SIEM. No FortiGate:

- Nas políticas de bloqueio, *Log Violation Traffic* = ativado (ou `set logtraffic all` na política).
- Envio por syslog: *Log & Report → Log Settings → Remote Logging* (ou `config log syslogd setting`).

Exemplo de log negado do FortiGate:

```text
date=2026-12-10 time=10:15:32 devname="FGT-01" devid="FG100F" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.0.20.15 srcport=51544 dstip=10.0.10.5 dstport=445 proto=6 action="deny" policyid=0 service="SMB"
```

## Regra Sigma

```yaml
title: Conexão negada pelo firewall
id: e7868f16-eabe-42c7-abe8-4f5eca8b9bcc
name: fw_negado
status: experimental
description: Tráfego negado pelo firewall
author: 4n4l1st4
date: 2026-12-10
logsource:
  category: firewall
detection:
  selection:
    action:
      - deny
      - drop
      - blocked
  condition: selection
level: informational
---
title: Varredura de portas bloqueada pelo firewall
id: a9f791ca-af66-4397-b3b5-75adcd3e5627
status: experimental
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.discovery
  - attack.t1046
correlation:
  type: value_count
  rules:
    - fw_negado
  group-by:
    - src_ip
  timespan: 1m
  condition:
    field: dst_port
    gte: 20
falsepositives:
  - Scanners de vulnerabilidade autorizados
  - Ferramentas de monitoramento e inventário de rede
level: medium
```

## Regra Wazuh

```xml
<group name="local,firewall,fortigate,recon,">
  <rule id="100710" level="2">
    <if_sid>81603</if_sid>
    <action type="pcre2">(?i)^(deny|drop|blocked)$</action>
    <description>FortiGate: conexão negada de $(srcip) para $(dstip):$(dstport)</description>
  </rule>

  <rule id="100711" level="8" frequency="20" timeframe="60">
    <if_matched_sid>100710</if_matched_sid>
    <same_srcip />
    <different_dstport />
    <description>Varredura de portas: 20+ portas negadas em 1 minuto vindas de $(srcip)</description>
    <mitre>
      <id>T1046</id>
    </mitre>
  </rule>

  <rule id="100712" level="12">
    <if_sid>100711</if_sid>
    <srcip>10.0.0.0/8</srcip>
    <srcip>172.16.0.0/12</srcip>
    <srcip>192.168.0.0/16</srcip>
    <description>Varredura de portas a partir da REDE INTERNA: $(srcip)</description>
    <mitre>
      <id>T1046</id>
    </mitre>
  </rule>
</group>
```

A 100710 tem nível 2: marca o evento sem gerar alerta, já que o padrão do Wazuh só registra alertas a partir do nível 3. A 100711 dispara com 20 portas diferentes em 1
minuto, e a 100712 sobe para nível 12 quando a origem é um IP privado (rede interna).

## Como testar

**Seguro em produção, com autorização por escrito** do responsável pela rede. Uma varredura, mesmo de teste, é
uma atividade que outras equipes podem interpretar como ataque. Avise o SOC e o NOC antes.

De uma máquina de teste da rede interna, contra um servidor que fica **do outro lado do firewall** e com
portas bloqueadas:

```bash
nmap -Pn -sS -p 1-100 -T3 IP_DO_SERVIDOR
```

**Resultado esperado:** um alerta de nível 12 (origem interna) com o IP da máquina de teste.

Se nada aparecer, confira se o firewall está **registrando** o tráfego negado. Muitas políticas de bloqueio vêm
com log desligado.

## Falsos positivos

Scanners de vulnerabilidade (Nessus, OpenVAS, Qualys), ferramentas de inventário e monitoramento. Crie exceção
pelo **IP de origem** desses servidores, mantendo a lista curta e documentada.

## Resposta

1. **Origem interna:** identifique a máquina e o usuário (DHCP, AD, EDR) e verifique se há malware. Uma estação
   fazendo varredura nas portas 445, 3389 e 22 é sinal forte de movimentação lateral.
2. **Origem externa:** normalmente basta bloquear o IP temporariamente. Veja se alguma porta foi **permitida**
   (`action=accept`) para essa origem no mesmo período.

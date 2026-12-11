---
title: "Servidor DHCP não autorizado (rogue DHCP) bloqueado pelo DHCP snooping"
plataforma: DHCP
fonte: "Syslog de switches Cisco (DHCP snooping)"
tatica: Acesso a Credenciais
mitre: [T1557.003]
severidade: Alta
teste: Laboratório
resumo: "Respostas DHCP vindas de porta não confiável: alguém tentando distribuir IP, gateway e DNS falsos na rede."
---

## O que detecta

Mensagens de **DHCP snooping** do switch avisando que descartou uma resposta DHCP (`DHCPOFFER` ou `DHCPACK`)
vinda de uma **porta não confiável**, ou seja, de algo que não é o servidor DHCP oficial.

```text
%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on untrusted port, message type: DHCPOFFER, MAC sa: 0050.56aa.bbcc
```

## Por que importa

Quem responde ao DHCP define o **gateway** e o **DNS** das máquinas. Um servidor DHCP falso (*rogue DHCP*)
permite ao atacante:

- colocar-se no meio do tráfego (**man-in-the-middle**) informando o próprio IP como gateway;
- informar um **DNS malicioso** e redirecionar sites internos para páginas falsas;
- causar **indisponibilidade**, distribuindo endereços errados.

Também acontece sem má intenção: um roteador doméstico ligado na rede por engano causa o mesmo estrago.

## Log necessário

1. **DHCP snooping** habilitado nos switches de acesso, com a porta do servidor DHCP oficial (e os *uplinks*)
   marcada como confiável:

   ```text
   ip dhcp snooping
   ip dhcp snooping vlan 10,20,30
   interface GigabitEthernet1/0/48
    ip dhcp snooping trust
   ```

2. Envio de syslog do switch para o SIEM, com nível 5 ou mais:

   ```text
   logging host 10.0.0.50
   logging trap notifications
   ```

3. No Wazuh, receba o syslog (bloco `<remote>` com `<connection>syslog</connection>` no `ossec.conf` do manager).

## Regra Sigma

```yaml
title: DHCP snooping - resposta DHCP em porta não confiável
id: 5f9b8dc2-592c-4dd3-b148-9fe9313a8a96
status: experimental
description: Detecta servidor DHCP não autorizado bloqueado pelo DHCP snooping em switches Cisco
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.credential-access
  - attack.collection
  - attack.t1557.003
logsource:
  product: cisco
  service: syslog
detection:
  keywords:
    - 'DHCP_SNOOPING_UNTRUSTED_PORT'
  condition: keywords
falsepositives:
  - Porta de servidor DHCP legítimo não marcada como confiável
level: high
```

## Regra Wazuh

```xml
<group name="local,network,dhcp,">
  <rule id="100610" level="12">
    <if_sid>4715</if_sid>
    <field name="cisco.mnemonic">^DHCP_SNOOPING_UNTRUSTED_PORT$</field>
    <regex type="pcre2">message type: DHCP(OFFER|ACK)</regex>
    <description>Servidor DHCP não autorizado bloqueado pelo DHCP snooping</description>
    <mitre>
      <id>T1557.003</id>
    </mitre>
  </rule>
</group>
```

A regra nativa **4715** do Wazuh agrupa as notificações do Cisco IOS e o decoder `cisco-ios` já separa o
campo `cisco.mnemonic`. Para switches de outros fabricantes, use a regra base do fabricante e a mensagem
equivalente (HPE/Aruba: `DHCP_SNOOP`; Huawei: `DHCP_SNP`), sempre conferindo com o `wazuh-logtest`.

## Como testar

**Somente em laboratório ou janela de manutenção**, numa VLAN de teste. Se o snooping estiver mal configurado,
um servidor DHCP de teste vai de fato entregar endereços para as máquinas.

1. Num notebook com Linux ligado a uma **porta de acesso** (não confiável) da VLAN de teste, suba um DHCP
   temporário com o `dnsmasq`:

   ```bash
   sudo ip addr add 192.168.250.1/24 dev eth0
   sudo dnsmasq --no-daemon --interface=eth0 --bind-interfaces --port=0 \
     --dhcp-range=192.168.250.100,192.168.250.110,5m
   ```

2. Em outra máquina da mesma VLAN, peça um IP (`sudo dhclient -v eth0` ou `ipconfig /renew`).
3. Pare o `dnsmasq` com `Ctrl+C` e remova o IP (`sudo ip addr del 192.168.250.1/24 dev eth0`).

**Resultado esperado:** o cliente **não** recebe IP da faixa 192.168.250.x, o switch gera a mensagem
`DHCP_SNOOPING_UNTRUSTED_PORT` e o SIEM gera um alerta de nível 12.

Se o cliente **receber** um IP 192.168.250.x, o snooping não está protegendo essa VLAN. Corrija antes de qualquer coisa.

## Falsos positivos

Um servidor DHCP **legítimo** novo ou movido de porta, sem a porta marcada como `trust`. Corrija a
configuração do switch, não a regra.

## Resposta

1. Identifique a origem: o MAC está na mensagem. Encontre a porta com `show mac address-table address <MAC>`.
2. Vá até o equipamento: é um roteador doméstico ligado por engano ou um dispositivo intencional?
3. Desligue a porta (`shutdown`) até entender o caso. Se for intencional, trate como incidente.

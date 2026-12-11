---
title: "Login administrativo no firewall a partir de IP externo"
plataforma: Firewall
fonte: "Log de eventos do firewall (exemplo: FortiGate)"
tatica: Acesso Inicial
mitre: [T1078, T1190]
severidade: Crítica
teste: Laboratório
resumo: "Login com sucesso na interface de administração do firewall vindo da internet: acesso que nunca deveria ser possível."
---

## O que detecta

Um **login administrativo com sucesso** no firewall (interface web, SSH ou console) em que o IP de origem **não
é privado**, ou seja, veio da internet.

## Por que importa

A interface de administração de firewalls e VPNs é um dos alvos favoritos de grupos de ransomware e de
espionagem. Falhas críticas em FortiGate, Palo Alto, Cisco e outros são exploradas **em massa** poucos dias depois
de publicadas, e credenciais de administrador vazam com frequência.

Em uma configuração correta, a administração **só é acessível pela rede interna** (ou por um bastion). Um login
vindo da internet significa uma de duas coisas: a interface está exposta (problema de configuração), ou alguém
de fora tem credencial de administrador (incidente).

## Log necessário

Logs de **eventos do sistema** do FortiGate (`type="event" subtype="system"`) enviados ao SIEM. O login gera:

```text
date=2026-12-10 time=03:12:44 devname="FGT-01" devid="FG100F" logid="0100032001" type="event" subtype="system" level="information" logdesc="Admin login successful" sn="1765336364" user="admin" ui="https(198.51.100.23)" method="https" srcip=198.51.100.23 dstip=203.0.113.1 action="login" status="success" reason="none" profile="super_admin" msg="Administrator admin logged in successfully from https(198.51.100.23)"
```

## Regra Sigma

```yaml
title: Login administrativo no firewall a partir de IP externo
id: 38ad0393-12cc-4427-acce-3ab93972031e
status: experimental
description: Detecta login administrativo com sucesso no FortiGate vindo de IP público
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.initial-access
  - attack.t1078
  - attack.t1190
logsource:
  product: fortinet
  service: fortigate
detection:
  selection:
    logdesc: 'Admin login successful'
  filter_privado:
    srcip|cidr:
      - '10.0.0.0/8'
      - '172.16.0.0/12'
      - '192.168.0.0/16'
  condition: selection and not filter_privado
falsepositives:
  - Administração remota terceirizada a partir de IP fixo documentado (prefira VPN)
level: critical
```

## Regra Wazuh

```xml
<group name="local,firewall,fortigate,authentication_success,">
  <!-- todo login administrativo começa como crítico... -->
  <rule id="100721" level="15">
    <if_sid>81626</if_sid>
    <description>FortiGate: login ADMINISTRATIVO vindo de IP EXTERNO $(srcip) (usuário $(dstuser))</description>
    <mitre>
      <id>T1078</id>
      <id>T1190</id>
    </mitre>
  </rule>

  <!-- ...e é rebaixado quando a origem é a rede interna -->
  <rule id="100720" level="3">
    <if_sid>100721</if_sid>
    <srcip>10.0.0.0/8</srcip>
    <srcip>172.16.0.0/12</srcip>
    <srcip>192.168.0.0/16</srcip>
    <description>FortiGate: login administrativo de $(dstuser) vindo da rede interna ($(srcip))</description>
  </rule>
</group>
```

A regra nativa **81626** do Wazuh já reconhece o login administrativo do FortiGate. A 100721 marca todo login
como crítico, e a 100720, filha dela, rebaixa para nível 3 quando a origem é um IP privado. Fazemos assim porque
várias tags `<srcip>` na mesma regra funcionam como **OU**: uma lista de negações (`!10.0.0.0/8`,
`!192.168.0.0/16`…) seria sempre verdadeira.

## Como testar

**Somente em laboratório.** Em produção, para gerar o evento real seria preciso expor a administração à
internet, que é justamente o que a regra quer evitar.

Num FortiGate de laboratório (a VM de avaliação serve), habilite temporariamente o acesso HTTPS administrativo
na interface WAN e faça login a partir de um IP público, como um celular no 4G.

Para validar só o SIEM em produção, **sem gerar o evento**, injete o log de exemplo acima com o `wazuh-logtest`
no manager:

```bash
/var/ossec/bin/wazuh-logtest
# cole a linha do log de exemplo e pressione Enter
```

**Resultado esperado:** o `wazuh-logtest` mostra que a regra **100721** (nível 15) foi acionada.

Faça também o teste **negativo**: troque `srcip=198.51.100.23` por `srcip=10.0.0.5` e confirme que o alerta
final é a 100720 (nível 3).

## Falsos positivos

Administração terceirizada a partir de um IP fixo. Mesmo assim, o certo é o fornecedor entrar por **VPN com MFA**
e administrar pela rede interna. Se não houver alternativa, crie exceção para **aquele IP e aquele usuário**.

## Resposta

1. **Imediatamente:** bloqueie o acesso administrativo pela WAN (`set allowaccess` na interface, ou *Trusted
   Hosts* no usuário administrador) e derrube a sessão.
2. Troque a senha do usuário usado e ative MFA para todos os administradores.
3. Revise as alterações de configuração feitas nessa sessão (logs `Configuration is changed`), com atenção a
   novos administradores, novas políticas e novas contas de VPN.
4. Confira se o firewall está na versão corrigida contra falhas recentes.

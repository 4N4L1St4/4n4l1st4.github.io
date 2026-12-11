---
title: "Log de eventos do Windows apagado"
plataforma: Windows
fonte: "Security evento 1102 / System evento 104"
tatica: Comprometimento de Defesas
mitre: [T1685.005]
severidade: Alta
teste: Laboratório
resumo: "Limpeza dos logs de eventos, feita por atacantes para apagar rastros antes ou depois de agir."
---

## O que detecta

A limpeza de logs do Windows:

- **1102** (canal Security): o log de **Segurança** foi apagado;
- **104** (canal System): qualquer outro log foi apagado (System, Application, PowerShell…).

## Por que importa

Raramente alguém precisa limpar logs em produção. Ransomware e operadores humanos fazem isso para dificultar a
investigação, geralmente com `wevtutil cl` ou `Clear-EventLog`. Se os logs são enviados ao SIEM em tempo real,
**o evento de limpeza é a última coisa que chega**, e passa a ser a evidência principal.

## Log necessário

Nenhuma configuração extra: os dois eventos são gerados sempre. Só garanta que os canais `Security` e `System`
estão sendo enviados ao SIEM.

## Regra Sigma

```yaml
title: Log de eventos do Windows apagado
id: 9da372ab-7d65-4de1-8a6b-42f3b8d3a0e0
status: experimental
description: Detecta a limpeza do log Security (1102) ou de outros logs (104)
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.defense-impairment
  - attack.t1685.005
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
falsepositives:
  - Manutenção raríssima e documentada
level: high
```

Para o evento 104, a regra é a mesma trocando `service: system` e `EventID: 104`.

## Regra Wazuh

```xml
<group name="local,windows,defense_evasion,">
  <rule id="100140" level="12">
    <if_group>windows</if_group>
    <field name="win.system.eventID">^1102$|^104$</field>
    <field name="win.system.providerName" type="pcre2">(?i)eventlog</field>
    <description>Log de eventos do Windows apagado em $(win.system.computer)</description>
    <mitre>
      <id>T1070.001</id>
    </mitre>
  </rule>
</group>
```

Na regra Wazuh a técnica aparece como **T1070.001**, a numeração antiga. Nas versões mais recentes do ATT&CK ela passou a
ser **T1685.005** (tática *Defense Impairment*), mas a base MITRE embutida no Wazuh ainda não conhece o código
novo e mostraria um aviso ao carregar a regra.

> O Wazuh já traz regras nativas para esses eventos. Esta versão unifica os dois com nível 12 e nome em
> português. Teste com o `wazuh-logtest` para confirmar qual regra dispara no seu ambiente.
{: .prompt-info }

## Como testar

**Somente em laboratório ou numa VM descartável.** Limpar o log em produção **destrói evidências reais**.

Numa VM de teste, como administrador:

```bat
wevtutil cl "Windows PowerShell"
wevtutil cl Security
```

**Resultado esperado:** um alerta para o evento 104 (primeiro comando) e outro para o 1102 (segundo). O evento
1102 mostra **quem** limpou o log (`SubjectUserName`).

## Falsos positivos

Praticamente nenhum em ambiente corporativo. Se algum processo legítimo limpar logs, documente e corrija o
processo em vez de criar exceção.

## Resposta

1. Trate como **incidente até prova em contrário**.
2. Identifique o usuário e o processo. No Sysmon, procure `wevtutil.exe` com `cl` ou `Clear-EventLog` no mesmo minuto.
3. Recupere o que foi apagado a partir do SIEM: tudo que já tinha sido enviado continua lá.
4. Verifique outras máquinas: atacantes costumam limpar logs em vários servidores de uma vez.

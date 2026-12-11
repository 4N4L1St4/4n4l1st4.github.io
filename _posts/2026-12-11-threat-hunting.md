---
title: "Threat hunting: caçar ameaças que não geraram alerta"
icone: crosshairs
date: 2026-12-10 14:50:00 -0300
categories: [Blue Team, N1]
tags: [blue team, threat hunting, hipótese, sysmon, mitre att&ck]
description: "O que é threat hunting, os três tipos de caçada, como escrever uma hipótese e um exemplo completo do início ao relatório."
image:
  path: /assets/img/posts/threat-hunting.webp
  alt: "Capa: Threat hunting: caçar ameaças que não geraram alerta"
---

Regras de detecção só pegam o que alguém previu. **Threat hunting** é procurar, de forma ativa, sinais de um
atacante que **não** dispararam nenhum alerta. A premissa é desconfortável, mas realista: *assuma que alguém já
está dentro*.

## Três formas de caçar

| Tipo | Ponto de partida | Exemplo |
|---|---|---|
| **Por hipótese** | Uma técnica de ataque plausível no seu ambiente | "Atacantes podem estar usando tarefas agendadas para persistência em servidores" |
| **Por inteligência (IOC/TTP)** | Um relatório ou alerta externo | "O relatório do grupo X cita o domínio Y e o uso de `rundll32` com DLL em `ProgramData`" |
| **Por análise de dados** | Estatística e anomalia | "Quais processos fazem conexões de rede raras no parque inteiro?" |

## O ciclo de uma caçada

1. **Hipótese:** curta, testável e ligada a uma técnica do [ATT&CK](/posts/mitre-attack/).
2. **Dados:** quais logs respondem à pergunta? Eles existem e cobrem o período?
3. **Investigação:** consultas, filtros, agregações. Comece amplo e vá estreitando.
4. **Resultado:** achou algo? Vira incidente. Não achou? Também é resultado: documente o que foi verificado.
5. **Automatizar:** o que funcionou vira **regra de detecção** para não precisar caçar de novo.

> A técnica mais poderosa de hunting é a **contagem de raridade** (*stack counting*): agrupe por um campo e
> olhe os valores que aparecem **poucas vezes**. Malware costuma ser a cauda da distribuição.
{: .prompt-tip }

## Exemplo completo

**Hipótese:** "Um atacante pode estar usando documentos do Office para baixar e executar código (T1566.001 → T1059)."

**Dados necessários:** criação de processos com processo pai (Sysmon evento 1 ou 4688 com linha de comando).

**Consulta 1: processos filhos do Office (Splunk):**

```text
index=sysmon EventCode=1
  (ParentImage="*\\winword.exe" OR ParentImage="*\\excel.exe" OR ParentImage="*\\outlook.exe" OR ParentImage="*\\powerpnt.exe")
| stats count values(CommandLine) as comandos by Image, host
| sort count
```

**Mesma ideia em KQL (Elastic):**

```text
event.code : "1" and process.parent.name : ("WINWORD.EXE" or "EXCEL.EXE" or "OUTLOOK.EXE")
```

**Consulta 2: raridade de processos que se conectam à internet:**

```text
index=sysmon EventCode=3 NOT (dest_ip=10.0.0.0/8 OR dest_ip=172.16.0.0/12 OR dest_ip=192.168.0.0/16)
| stats dc(host) as maquinas count by Image
| where maquinas < 3
| sort maquinas
```

Um executável que fala com a internet em **uma única máquina** do parque merece uma olhada.

**Consulta 3: PowerShell com download ou conteúdo codificado:**

```text
index=sysmon EventCode=1 Image="*\\powershell.exe"
  (CommandLine="*-enc*" OR CommandLine="*DownloadString*" OR CommandLine="*Invoke-WebRequest*" OR CommandLine="*IEX*")
| table _time host User ParentImage CommandLine
```

**Análise:** para cada resultado, responda: o pai faz sentido? O usuário costuma fazer isso? O destino é
conhecido? Existe um arquivo baixado e executado em seguida (eventos 11 e 1)?

**Documentação mínima da caçada:**

| Campo | Exemplo |
|---|---|
| Hipótese | Office baixando e executando código |
| Técnicas | T1566.001, T1059.001 |
| Fontes | Sysmon 1, 3 e 11, 30 dias, 1.200 estações |
| Consultas | (links ou texto) |
| Achados | 2 macros legítimas do financeiro (exceção documentada), 0 maliciosos |
| Melhoria | Nova regra "Office criando PowerShell" em produção |

## Ideias de hipóteses para começar

- Contas de serviço fazendo logon interativo (4624 tipo 2 ou 10).
- Execução de `certutil`, `bitsadmin`, `mshta`, `rundll32` ou `regsvr32` com URL na linha de comando (LOLBins).
- Novos serviços ou tarefas agendadas fora da janela de mudança.
- Estações fazendo conexões SMB (445) para muitas outras estações.
- Consultas DNS com nomes muito longos ou com muitos NXDOMAIN.
- Logons de um mesmo usuário em muitas máquinas em pouco tempo.

## Pré-requisitos

Hunting depende de **telemetria boa**. Antes de começar, garanta Sysmon (ou EDR) nos endpoints, logs de DNS e
proxy, logs do AD e retenção de pelo menos 30–90 dias. Sem dados, a caçada não tem como dar resultado.

## Teste seu conhecimento

1. Qual a diferença entre responder a um alerta e fazer threat hunting?
2. O que é contagem de raridade e por que funciona?
3. Uma caçada que não encontrou nada foi um desperdício?

<details markdown="1">
<summary>Respostas</summary>

1. O alerta parte de uma regra que já disparou; o hunting parte de uma hipótese, sem alerta prévio.
2. Agrupar eventos por um campo e analisar os valores menos frequentes. Funciona porque o comportamento normal se
   repete muito, e o anômalo tende a ser raro.
3. Não: ela confirma (com evidência) que a técnica não foi encontrada, mostra lacunas de log e geralmente gera uma nova detecção.

</details>

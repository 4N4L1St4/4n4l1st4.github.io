---
title: "Hunting por comportamento: hipóteses, stacking e cauda longa"
icone: magnifying-glass-location
date: 2026-12-10 16:20:00 -0300
categories: [Blue Team, N2]
tags: [blue team, threat hunting, ioa, peak, stacking]
description: "Como sair da caça por IOC e caçar comportamentos (IOA): o modelo PEAK, hipóteses no formato ABLE, as técnicas de stacking, cauda longa e baseline, e três caçadas completas."
image:
  path: /assets/img/posts/hunting-por-comportamento.webp
  alt: "Capa: Hunting por comportamento: hipóteses, stacking e cauda longa"
---

No N1 você viu o [ciclo do threat hunting](/posts/threat-hunting/) e a diferença entre
[IOC e IOA](/posts/ioc-indicadores-de-comprometimento/). Procurar um hash ou um IP de um relatório é útil, mas
fica no pé da Pirâmide da Dor: o atacante troca o hash em minutos. O hunting do N2 mira o **comportamento**,
aquilo que o atacante precisa fazer seja qual for a ferramenta: rodar código, ganhar persistência, ler a memória
do LSASS, falar com o C2.

## IOC x IOA em uma linha

- **IOC** responde "*isto* já foi visto em um ataque?" (hash, IP, domínio).
- **IOA** responde "*isto* se comporta como um ataque?" (Word abrindo PowerShell, processo lendo o LSASS,
  conexão a cada 60 segundos).

Uma caçada por IOA continua funcionando quando o atacante troca de ferramenta. É por isso que ela vale mais.

## O modelo PEAK

O **PEAK** (*Prepare, Execute, Act with Knowledge*), publicado pela equipe SURGe da Splunk, organiza a caçada em
três fases e serve para qualquer ferramenta.

| Fase | O que fazer |
|---|---|
| **Preparar** | Escolher o tema, estudar a técnica, escrever a hipótese, conferir se os dados existem |
| **Executar** | Buscar, analisar, refinar, pivotar; escalar para incidente se achar algo |
| **Agir com o conhecimento** | Documentar, criar a detecção automática, registrar lacunas de log |

O PEAK define três tipos de caçada:

- **Por hipótese:** "o atacante está fazendo X aqui".
- **Por baseline:** entender o normal de um dado e investigar o que foge dele.
- **Por modelo (M-ATH):** usar estatística ou aprendizado de máquina para achar anomalias.

## Escrevendo uma boa hipótese (ABLE)

Uma hipótese vaga ("há malware na rede") não leva a lugar nenhum. O PEAK sugere o formato **ABLE**:

| Letra | Significado | Exemplo |
|---|---|---|
| **A**ctor | Quem (opcional) | Grupos de ransomware |
| **B**ehavior | O comportamento | Leem a memória do LSASS para obter credenciais |
| **L**ocation | Onde | Servidores Windows da rede de produção |
| **E**vidence | Que dado mostra isso | Sysmon 10 com `TargetImage` = `lsass.exe` |

Se você não consegue preencher o **E**, a caçada já produziu um resultado: uma lacuna de log que precisa ser
fechada antes.

## Três técnicas de análise

### Stacking (empilhamento)

Agrupar um campo e contar. O malicioso costuma estar **nas contagens baixas**. Exemplo: todos os processos pai
que abriram o PowerShell na última semana.

```text
index=sysmon EventCode=1 (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| stats count dc(host) AS hosts BY ParentImage
| sort count
```

`explorer.exe` com milhares de ocorrências é o usuário abrindo o PowerShell. `w3wp.exe` com 2 ocorrências é um
servidor web rodando comando, e merece ser olhado agora.

### Cauda longa

É o stacking aplicado em larga escala: ordenar pela frequência e olhar só a **cauda**, os valores que aparecem
em uma ou duas máquinas. Funciona muito bem com caminho de executável, nome de serviço, tarefa agendada e
*user-agent*.

```text
index=sysmon EventCode=1 Image="C:\\Users\\*"
| stats dc(host) AS hosts count BY Image
| where hosts <= 2
| sort hosts
```

### Baseline

Comparar o período atual com um período "normal". Exemplo: contas de serviço que passaram a logar em máquinas
onde nunca logaram nos últimos 30 dias.

```text
index=wineventlog EventCode=4624 TargetUserName="svc_*" earliest=-30d
| eval periodo=if(_time >= relative_time(now(), "-1d"), "hoje", "antes")
| stats values(periodo) AS periodos BY TargetUserName host
| where mvcount(periodos)=1 AND periodos="hoje"
```

## Caçada 1: acesso à memória do LSASS

- **Hipótese:** um atacante com privilégio de administrador está lendo a memória do LSASS para obter
  credenciais (T1003.001) nas estações.
- **Evidência:** Sysmon 10 (ProcessAccess) com `TargetImage` terminando em `lsass.exe`. O Sysmon precisa estar
  configurado para registrar esse evento.

```text
index=sysmon EventCode=10 TargetImage="*\\lsass.exe"
  NOT SourceImage IN ("*\\MsMpEng.exe", "*\\csrss.exe", "*\\wininit.exe", "*\\svchost.exe")
| stats count values(GrantedAccess) AS acessos BY host SourceImage
| sort count
```

- **Análise:** antivírus e agentes de backup legítimos aparecem sempre, e em todas as máquinas. Desconfie de
  binários em pastas de usuário, de `rundll32.exe` (que pode carregar `comsvcs.dll` para gerar um dump) e de
  acessos como `0x1010` ou `0x1FFFFF` vindos de processos inesperados.
- **Ação:** os executáveis legítimos entram em uma lista de exceções. O resto vira regra (veja a regra de
  [acesso à memória do LSASS](/deteccao/win-acesso-memoria-lsass/) na aba Detecção).

## Caçada 2: binários do sistema em lugar errado

- **Hipótese:** o malware está se disfarçando com nomes de binários do Windows (T1036.005) para passar
  despercebido.
- **Evidência:** Sysmon 1, campo `Image`.

```text
index=sysmon EventCode=1
  (Image="*\\svchost.exe" OR Image="*\\lsass.exe" OR Image="*\\services.exe" OR Image="*\\csrss.exe")
  NOT (Image="C:\\Windows\\System32\\*" OR Image="C:\\Windows\\SysWOW64\\*")
| table _time host User Image ParentImage CommandLine
```

- **Análise:** qualquer resultado é muito suspeito. `svchost.exe` legítimo só roda de `System32` e tem
  `services.exe` como pai.

## Caçada 3: beaconing por DNS

- **Hipótese:** uma máquina comprometida consulta o domínio do C2 em intervalos regulares (T1071.004).
- **Evidência:** logs do servidor DNS ou Sysmon 22 (DNSQuery).

```text
index=sysmon EventCode=22
| bin _time span=1h
| stats count BY host QueryName _time
| stats count AS horas_com_consulta avg(count) AS media BY host QueryName
| where horas_com_consulta >= 20 AND media < 100
| sort - horas_com_consulta
```

- **Análise:** domínios que aparecem quase todas as horas do dia, com volume baixo e constante, são candidatos.
  Tire da lista os conhecidos (atualizações, antivírus, telemetria) e olhe a idade do domínio dos que sobrarem.

## Agir com o conhecimento

Toda caçada termina com um registro, mesmo que não tenha achado nada:

- hipótese, período e fontes de dados usadas;
- consultas finais;
- o que era normal (vira lista de exceção) e o que foi escalado;
- lacunas encontradas (log ausente, campo que não chega ao SIEM);
- a regra criada ou o motivo para não criar.

Uma caçada que vira regra automática nunca precisa ser repetida à mão. É assim que o hunting melhora o SOC.

## Teste seu conhecimento

1. Reescreva a hipótese "pode ter atacante na rede" no formato ABLE.
2. No stacking de processos pai do PowerShell, por que `w3wp.exe` com 2 ocorrências chama mais atenção que
   `explorer.exe` com 5.000?
3. A caçada não achou nada. O que deve ser entregue mesmo assim?

<details markdown="1">
<summary>Respostas</summary>

1. Exemplo: "Operadores de ransomware (A) usam PsExec para executar comandos remotamente (B) nos servidores de
   arquivos (L), o que gera serviço novo 7045 e logon tipo 3 de outra máquina interna (E)."
2. Porque `w3wp.exe` é o processo do IIS: um servidor web abrindo PowerShell indica web shell ou exploração. O
   `explorer.exe` é o usuário abrindo o programa pelo menu, comportamento comum.
3. A documentação: hipótese, consultas, o que foi considerado normal, lacunas de dados e, se fizer sentido, uma
   regra automática baseada na consulta.

</details>

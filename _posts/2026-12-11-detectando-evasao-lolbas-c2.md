---
title: "Detectando evasão: LOLBAS, frameworks de C2 e ataques às defesas"
icone: mask
date: 2026-12-10 18:30:00 -0300
categories: [Blue Team, N2]
tags: [blue team, lolbas, c2, cobalt strike, sliver, evasão, detecção]
description: "Como atacantes usam binários do próprio Windows, o que frameworks como Cobalt Strike e Sliver deixam para trás, como reconhecer quem desliga antivírus e apaga logs, e um laboratório para testar as detecções."
image:
  path: /assets/img/posts/detectando-evasao-lolbas-c2.webp
  alt: "Capa: Detectando evasão: LOLBAS, frameworks de C2 e ataques às defesas"
---

Atacantes experientes evitam o óbvio: não trazem um `malware.exe`, usam ferramentas que já estão no Windows;
não abrem uma conexão estranha, disfarçam o C2 de tráfego web; e, quando podem, cegam a defesa antes de agir.
Esta aula trata das três frentes **pelo lado de quem detecta**. O objetivo não é ensinar a evadir, e sim saber o
que cada técnica deixa nos logs.

## Living off the land: os LOLBAS

**LOLBAS** (*Living Off The Land Binaries, Scripts and Libraries*) são programas assinados pela Microsoft que
fazem algo útil para o atacante além da função original: baixar arquivos, executar código, contornar controles de
aplicação. O catálogo público fica em [lolbas-project.github.io](https://lolbas-project.github.io/) e vale como
lista de coisas a monitorar.

| Binário | Abuso comum | O que observar | ATT&CK |
|---|---|---|---|
| `certutil.exe` | Baixar arquivo, decodificar Base64 | `-urlcache`, `-split`, `-decode` na linha de comando; conexão de rede do processo | T1105, T1140 |
| `bitsadmin.exe` | Baixar arquivo em segundo plano | `/transfer`, `/addfile` | T1197 |
| `mshta.exe` | Executar HTA ou script remoto | URL ou `javascript:` na linha de comando; filho de Office ou navegador | T1218.005 |
| `rundll32.exe` | Executar DLL ou script | DLL em pasta de usuário; `javascript:`; **sem argumentos** | T1218.011 |
| `regsvr32.exe` | Executar scriptlet remoto | `/i:http`, `scrobj.dll` | T1218.010 |
| `msbuild.exe` | Compilar e rodar código de um projeto | Fora de máquinas de desenvolvimento; projeto em `Temp` | T1127.001 |
| `wmic.exe` | Executar código, inclusive remoto | `process call create`, `/format:` com URL | T1047, T1220 |

Três padrões cobrem a maior parte dos casos:

1. **Linha de comando** com parâmetros de download ou execução remota.
2. **Conexão de rede** feita por um binário que normalmente não fala com a internet (Sysmon 3).
3. **Pai incomum**: Office, navegador ou serviço web abrindo um desses binários.

```text
index=sysmon EventCode=3
  (Image="*\\certutil.exe" OR Image="*\\mshta.exe" OR Image="*\\regsvr32.exe" OR Image="*\\rundll32.exe" OR Image="*\\msbuild.exe")
  NOT (DestinationIp="10.*" OR DestinationIp="192.168.*")
| stats count values(DestinationHostname) AS destinos BY host Image
```

## Frameworks de C2

**Cobalt Strike**, **Sliver**, **Mythic** e **Havoc** são frameworks de comando e controle criados para testes de
intrusão e Red Team. Versões piratas ou abertas são muito usadas por criminosos. São configuráveis, então nenhum
indicador é garantido, mas muitos operadores mantêm valores padrão.

| Camada | Sinal |
|---|---|
| **Processo** | `rundll32.exe` **sem argumentos** iniciado por outro processo, que é o processo "sacrificial" padrão para executar módulos; `powershell.exe` ou `cmd.exe` filhos dele |
| **Pipes nomeados** (Sysmon 17/18) | Nomes padrão conhecidos do Cobalt Strike, como `\MSSE-<número>-server`, `\msagent_<n>`, `\postex_<n>`, `\status_<n>` |
| **Memória** | Regiões injetadas (veja [forense de memória](/posts/forense-de-memoria-volatility/)); regras YARA públicas para *beacons* |
| **Rede** | Beaconing com variação controlada (*jitter*); certificados TLS padrão ou autoassinados; impressões digitais **JA3/JA4** (cliente) e **JARM** (servidor) conhecidas; URIs e *user-agents* fixos dos perfis padrão |
| **DNS** | C2 por DNS: muitos subdomínios longos e únicos para o mesmo domínio, consultas TXT ou A em ritmo constante |

```text
index=sysmon EventCode=1 Image="*\\rundll32.exe"
| where match(CommandLine, "(?i)rundll32(.exe)?\"?[[:space:]]*$")
| table _time host ParentImage CommandLine User
```

> Indicadores de ferramentas (pipe, certificado, JA3) mudam com uma linha de configuração. Use-os, mas apoie a
> detecção principal no **comportamento**: injeção, processo sem argumentos, beaconing, acesso ao LSASS.
{: .prompt-info }

## Ataques às defesas

Antes de agir, o atacante tenta desligar o que pode vê-lo. Essas ações são barulhentas e quase nunca legítimas
fora de uma mudança planejada, o que as torna ótimas para alerta de alta prioridade.

| Ação | Evento | ATT&CK |
|---|---|---|
| Desligar a proteção em tempo real do Defender | 5001 no `Windows Defender/Operational` | T1685 |
| Adicionar exclusão no Defender (pasta, processo, extensão) | 5007 (configuração alterada), com o caminho `Exclusions` | T1685 |
| `Set-MpPreference -DisableRealtimeMonitoring`, `Add-MpPreference -ExclusionPath` | 4104 | T1685 |
| Parar ou desabilitar o serviço do EDR ou antivírus | 7036 e 7040 no System; alerta de *tamper* do próprio EDR | T1685 |
| Limpar o log de segurança | 1102 (Security), 104 (System) | T1685.005 |
| Desligar a auditoria ou o canal de log | 4719 (política alterada); `wevtutil sl ... /e:false` | T1685.001 |
| Burlar o AMSI no PowerShell | 4104 com `AmsiUtils`, `amsiInitFailed`, `AmsiScanBuffer` | T1685 |

Veja as regras prontas de [log de auditoria limpo](/deteccao/win-log-de-auditoria-limpo/) e
[PowerShell codificado](/deteccao/win-powershell-codificado/) na aba Detecção.

> Monitore também o **silêncio**: uma máquina que parou de enviar eventos ao SIEM, ou um agente de EDR que ficou
> offline, pode ser o primeiro sinal de que a defesa foi desligada.
{: .prompt-warning }

## Laboratório: testando as detecções

Em uma VM isolada, com Sysmon e envio ao SIEM, execute testes do **Atomic Red Team** (instalação na aula de
[treino prático](/posts/treino-pratico-blue-team/)) e confira se cada busca desta aula encontra o evento:

| Teste | Técnica | Evidência esperada |
|---|---|---|
| `Invoke-AtomicTest T1105` (teste do certutil baixando arquivo) | T1105 | Sysmon 1 com `-urlcache`; Sysmon 3 do `certutil.exe` |
| `Invoke-AtomicTest T1218.005` (testes do mshta) | T1218.005 | `mshta.exe` com script na linha de comando |
| `Invoke-AtomicTest T1218.010` (teste do regsvr32 com scriptlet) | T1218.010 | `regsvr32.exe` com `/i:` e `scrobj.dll` |
| Desligar e religar o Defender em tempo real | T1685 | 5001 e 4104 |

Rode antes com `-ShowDetailsBrief` para listar os testes, escolha um com `-TestNumbers` (os números mudam entre
versões) e sempre rode `-Cleanup` no fim.

## Relatório de uma ameaça evasiva

Ao investigar um caso desse tipo, o relatório deve responder, além do básico:

- **Que defesas foram contornadas e como** (exclusão no Defender, log limpo, LOLBAS usados).
- **Por que a detecção falhou ou atrasou**, com a evidência que existia e não gerou alerta.
- **Que detecções novas foram criadas** e como foram testadas.

Esse é o tipo de caso que mais melhora o SOC: cada técnica de evasão encontrada vira uma regra que o atacante
seguinte vai ter de contornar.

## Teste seu conhecimento

1. Quais são os três padrões que cobrem a maior parte do abuso de LOLBAS?
2. Por que `rundll32.exe` sem argumentos é suspeito?
3. Um evento 5007 mostra uma exclusão nova em `C:\ProgramData\Update`. O que fazer?

<details markdown="1">
<summary>Respostas</summary>

1. Linha de comando com parâmetros de download ou execução remota; conexão de rede feita por um binário que
   normalmente não usa a rede; e processo pai incomum (Office, navegador, servidor web).
2. Porque o `rundll32` sempre precisa de uma DLL e de uma função para executar. Sem argumentos, ele não faz nada
   sozinho, a não ser que código tenha sido injetado nele, que é o comportamento padrão de vários frameworks de C2.
3. Tratar como incidente: descobrir quem e que processo criou a exclusão (4104, logon associado), o que existe na
   pasta, remover a exclusão e verificar outras máquinas com a mesma configuração.

</details>

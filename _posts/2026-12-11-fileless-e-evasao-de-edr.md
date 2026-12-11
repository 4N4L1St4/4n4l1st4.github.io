---
title: "Ataques fileless e evasão de EDR: como funcionam e onde ainda deixam rastro"
icone: ghost
date: 2026-12-10 20:30:00 -0300
categories: [Blue Team, N3]
tags: [blue team, fileless, edr, evasão, amsi, etw, byovd, detecção]
description: "O que é (e o que não é) um ataque fileless, as famílias de técnicas para cegar ou enganar o EDR, e a telemetria que continua mostrando o atacante: carregamento do .NET, pilha de chamadas, drivers vulneráveis, silêncio do sensor."
image:
  path: /assets/img/posts/fileless-e-evasao-de-edr.webp
  alt: "Capa: Ataques fileless e evasão de EDR: como funcionam e onde ainda deixam rastro"
---

"Fileless" virou palavra de marketing, mas descreve uma tendência real: atacantes evitam gravar executáveis no
disco, onde antivírus e EDR olham com mais atenção, e executam tudo na memória, a partir de ferramentas legítimas.
Ao mesmo tempo, os mais experientes tentam **cegar o EDR** antes de agir. O analista N3 precisa entender essas
técnicas em nível de conceito para saber **que telemetria ainda funciona** quando elas são usadas. Esta aula não
ensina a evadir; ensina onde a evasão deixa rastro.

## O que é fileless

Quase nada é 100% sem arquivo. A classificação útil é:

| Tipo | Exemplo | Onde fica o rastro |
|---|---|---|
| **Sem arquivo nenhum** | Exploração de serviço de rede que roda código só na memória | Memória, conexões de rede, comportamento do processo explorado |
| **Arquivo indireto** | Código guardado no registro, em assinatura WMI ou em tarefa agendada, executado pelo PowerShell ou `mshta` | Registro (Sysmon 13), WMI (19 a 21), 4104 |
| **Arquivo legítimo, carga na memória** | Script que baixa e executa um assembly .NET ou shellcode na memória | 4104, carregamento do runtime .NET (Sysmon 7), conexões |

Exemplo típico: uma chave Run executa `powershell -w hidden`, que lê um valor do registro com código em Base64,
decodifica e carrega um assembly .NET na memória. No disco, só existe um valor de registro.

## Telemetria que pega o fileless

- **Script Block Logging (4104):** grava o código depois de decodificado. É o melhor amigo contra PowerShell em
  memória (aula de [logs avançados](/posts/logs-avancados-powershell-wmi/)).
- **AMSI:** a interface pela qual PowerShell, VBScript, JScript, macros do Office e .NET entregam o conteúdo ao
  antivírus **antes** de executar. É por isso que o atacante tenta desativá-lo.
- **Carregamento do .NET em processo incomum:** `clr.dll` ou `mscoree.dll` carregados (Sysmon 7) em processos que
  não são .NET, como `notepad.exe` ou `rundll32.exe`, indicam execução de assembly na memória.
- **Registro com conteúdo grande ou codificado:** valores enormes ou em Base64 sob `HKCU\Software` usados por um
  script.
- **Memória:** regiões injetadas, como na aula de [memória avançada](/posts/memoria-avancada-injecao-rootkits/).

```text
index=sysmon EventCode=7 (ImageLoaded="*\\clr.dll" OR ImageLoaded="*\\mscoree.dll")
  (Image="*\\notepad.exe" OR Image="*\\rundll32.exe" OR Image="*\\regsvr32.exe" OR Image="*\\svchost.exe" OR Image="*\\werfault.exe")
| stats count values(ImageLoaded) BY host Image
```

## Famílias de técnicas contra o EDR

O EDR depende de algumas fontes de dados dentro do sistema. Cada família de evasão ataca uma delas.

| Família | Ideia | O que costuma denunciar |
|---|---|---|
| **Desativar o AMSI** | Alterar na memória a função que envia conteúdo para análise | Cadeias como `AmsiUtils` e `amsiInitFailed` no 4104 (quando ainda registrado); alerta do próprio EDR; comportamento seguinte sem nenhum evento de script |
| **Desligar o ETW do usuário** | Desativar o rastreamento de eventos dentro do processo, para o .NET não reportar assemblies | Processo que carrega o .NET e não gera eventos de assembly; alertas de *tamper* do EDR |
| **Remover hooks (*unhooking*)** | Substituir a cópia da `ntdll.dll` em memória por uma limpa, para fugir dos ganchos do EDR em modo usuário | Leitura da `ntdll.dll` do disco ou de `\KnownDlls` por processo incomum; telemetria de kernel do EDR continua vendo as ações |
| **Chamadas de sistema diretas** | Chamar o kernel sem passar pela `ntdll` | Pilha de chamadas com endereço fora de módulos conhecidos; EDRs com telemetria de kernel (ETW Threat Intelligence) veem a ação mesmo assim |
| **Falsificar o processo pai** (*PPID spoofing*) | Fazer o processo parecer filho de outro | Diferença entre o pai declarado e o processo que realmente pediu a criação (EDRs registram os dois) |
| **Driver vulnerável** (*BYOVD*) | Carregar um driver legítimo com falha para encerrar o EDR a partir do kernel | Sysmon 6 com driver conhecido como vulnerável; serviço de driver novo (7045 com tipo kernel); sensor do EDR parando |
| **Desinstalar ou parar o agente** | Usar privilégio de administrador para remover o EDR | Eventos de serviço, alerta de *tamper*, **agente offline** no console |

> Nenhuma dessas técnicas é invisível para todas as fontes ao mesmo tempo. O atacante cega uma camada; a defesa
> em profundidade (EDR + Sysmon + logs nativos + rede + monitoramento de saúde do agente) mantém outras abertas.
{: .prompt-info }

## Detecções de alto valor

1. **Saúde do sensor como alerta de segurança.** Agente de EDR que ficou offline, parou de enviar eventos ou foi
   desinstalado fora de uma mudança aprovada deve gerar alerta crítico, não chamado de suporte.
2. **Drivers vulneráveis.** Compare o hash de todo driver carregado (Sysmon 6) com a lista do
   [LOLDrivers](https://www.loldrivers.io/) e ative a **lista de bloqueio de drivers vulneráveis** da Microsoft
   (padrão no Windows 11 com HVCI).
3. **Pilha de chamadas.** O Sysmon 10 traz o campo `CallTrace`. Acesso ao LSASS cuja pilha passa por regiões
   `UNKNOWN` (sem módulo) indica código injetado ou chamadas diretas.
4. **.NET em processo incomum** (consulta acima).
5. **Silêncio estranho:** host que gera muito menos eventos do que os pares do mesmo perfil.

```text
index=sysmon EventCode=10 TargetImage="*\\lsass.exe" CallTrace="*UNKNOWN*"
| table _time host SourceImage GrantedAccess CallTrace
```

## Prevenção que reduz a superfície

- **Regras ASR** do Defender (por exemplo, bloquear o Office de criar processos filhos e de injetar código, bloquear
  roubo de credenciais do LSASS).
- **LSA Protection** (LSASS como processo protegido) e **Credential Guard**.
- **Controle de aplicações** (WDAC ou AppLocker) para impedir binários e scripts não autorizados, inclusive vários
  LOLBAS.
- **HVCI** (integridade de memória) e a lista de bloqueio de drivers.
- **Proteção contra adulteração** (*tamper protection*) ligada no EDR e no Defender.
- **Remover o PowerShell 2.0** e restringir o modo de linguagem do PowerShell onde possível.

## Teste seu conhecimento

1. Por que "fileless" raramente significa "sem nenhum rastro no disco"?
2. Um EDR moderno ainda pode ver um ataque que usa chamadas de sistema diretas. Por quê?
3. Por que o agente do EDR ficar offline deve ser tratado como alerta de segurança?

<details markdown="1">
<summary>Respostas</summary>

1. Porque a carga costuma ficar guardada em algum lugar para persistir (registro, WMI, tarefa) e porque a execução
   gera eventos (4104, Sysmon, conexões). O que falta é o executável malicioso tradicional.
2. Porque as chamadas diretas só evitam os ganchos em modo usuário. A telemetria do kernel (como o ETW Threat
   Intelligence) e a análise da pilha de chamadas continuam registrando a ação.
3. Porque desligar ou remover o EDR é um passo comum antes do ataque principal (ransomware, roubo de credenciais).
   Se for tratado como problema de suporte, o atacante ganha horas sem ser visto.

</details>

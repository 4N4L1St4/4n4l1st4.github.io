---
title: "Entrega de cargas e o que o EDR vê: anexos, LNK, ISO, HTA, LOLBins e DLL sideloading"
icone: box
date: 2026-12-11 09:30:00 -0300
categories: [Purple Team, N2]
tags: [purple team, payloads, edr, acesso inicial, lolbas, sideloading, mark of the web]
description: "Os formatos de carga mais usados no acesso inicial, organizados pela cadeia de execução e pela telemetria que deixam (processo pai e filho, Mark of the Web, carregamento de DLL), com testes seguros para validar a defesa e os controles que mais reduzem o risco."
image:
  path: /assets/img/posts/entrega-de-cargas-e-deteccao.webp
  alt: "Capa: Entrega de cargas e o que o EDR vê: anexos, LNK, ISO, HTA, LOLBins e DLL sideloading"
---

Uma "carga" (*payload*) é o que o atacante faz o usuário ou o sistema executar para ganhar o primeiro ponto de
apoio. O Purple Team não precisa criar cargas novas: precisa saber **quais formatos os atacantes usam hoje** e
verificar, com testes inofensivos, se cada etapa da cadeia é bloqueada ou detectada.

## A cadeia típica

```text
E-mail / download ─▶ Contêiner ─▶ Gatilho ─▶ Execução indireta ─▶ Carga final
 (anexo, link)        (ZIP, ISO,    (LNK, HTA,   (mshta, rundll32,     (loader,
                       IMG, VHD)     JS, macro)    regsvr32, DLL lateral) RAT, stealer)
```

Cada seta é uma oportunidade de detecção.

## Formatos e telemetria

| Formato | Por que atacantes usam | O que o EDR e o Sysmon veem |
|---|---|---|
| **Documento com macro** | Clássico; hoje bloqueado por padrão em arquivos da internet | Office (`winword.exe`, `excel.exe`) gerando `cmd`, `powershell`, `wscript` |
| **ISO, IMG, VHD** | Arquivos dentro não herdavam o *Mark of the Web* em versões antigas do Windows | Montagem de disco virtual; execução a partir de uma unidade nova (ex.: `E:\`) |
| **LNK** (atalho) | Ícone disfarçado de documento, executa um comando | `explorer.exe` gerando `cmd`/`powershell` com linha de comando longa |
| **HTA** | Aplicação HTML executada pelo `mshta.exe` | `mshta.exe` com conexões de rede ou gerando processos |
| **JS, VBS, WSF** | Executados pelo Windows Script Host | `wscript.exe`/`cscript.exe` a partir de pastas de download ou temporárias |
| **OneNote, SVG, HTML smuggling** | Contornar filtros de anexo | Navegador ou OneNote gerando processos; arquivos criados em Downloads |
| **DLL sideloading** | Executável legítimo e assinado carrega uma DLL maliciosa ao lado dele | Sysmon 7: DLL **não assinada** carregada por binário assinado, em pasta de usuário |
| **MSI, instaladores falsos** | Anúncios maliciosos e sites falsos | `msiexec.exe` baixando de URL, instaladores em Downloads |

### O *Mark of the Web*

Arquivos baixados da internet recebem o fluxo alternativo `Zone.Identifier` com `ZoneId=3`. É ele que faz o Office
bloquear macros e o Windows exibir avisos. Muitas técnicas de entrega existem para **perder** essa marca. O Sysmon
registra a criação desses fluxos no evento 15:

```powershell
Get-Item .\fatura.zip -Stream Zone.Identifier
Get-Content .\fatura.zip -Stream Zone.Identifier
```

## Regras que valem para todos os formatos

Em vez de uma regra por formato, as regras mais robustas olham para o **comportamento**:

- processos de **Office, leitores de PDF, navegadores e clientes de e-mail** gerando interpretadores
  (`powershell`, `cmd`, `wscript`, `mshta`, `rundll32`, `regsvr32`);
- executáveis e scripts rodando de **Downloads, Temp, AppData ou unidades montadas** de ISO;
- **binários do sistema** (LOLBins) com conexões de rede incomuns (aula de
  [evasão com LOLBAS](/posts/detectando-evasao-lolbas-c2/));
- DLLs não assinadas carregadas por executáveis assinados fora de `Program Files`.

## Testando com segurança

Teste cada etapa no **laboratório**, com cargas que não fazem nada de perigoso. O objetivo é exercitar a cadeia, não
criar malware.

| Etapa | Teste inofensivo | Resultado esperado |
|---|---|---|
| Anexo bloqueado no gateway | Arquivo **EICAR** em um ZIP enviado para caixa de teste | Quarentena |
| Macro bloqueada | Documento com macro que só abre a calculadora, baixado pela internet | Macro bloqueada (MOTW) |
| Office gerando processo | Atomic Red Team para T1204.002 | Alerta "Office gerando interpretador" |
| LOLBin executando script | Atomic Red Team para T1218.005 (`mshta`) e T1218.011 (`rundll32`) | Alerta de LOLBin |
| Execução de pasta de usuário | Copiar `calc.exe` para `%TEMP%` e executar | Registro ou alerta, conforme a política |
| ISO montada | Montar uma ISO com um `.bat` que roda `whoami` | Execução a partir da unidade montada registrada |

> Não procure nem use técnicas para "passar pelo EDR". O objetivo do Purple Team é saber o que a defesa **vê** com
> técnicas conhecidas e fechar as lacunas, não desenvolver evasão.
{: .prompt-info }

## Controles que mais reduzem o risco

1. **Macros de arquivos da internet bloqueadas** (padrão no Office atual; confirme por GPO).
2. **Associação de extensões perigosas** (`.hta`, `.js`, `.vbs`, `.wsf`) para abrir no Bloco de Notas.
3. **Regras de redução de superfície de ataque (ASR)** do Microsoft Defender, por exemplo: bloquear processos
   filhos do Office, bloquear execução de scripts ofuscados, bloquear executáveis vindos de e-mail.
4. **Controle de aplicações** (AppLocker, WDAC) impedindo execução em pastas de usuário.
5. Bloqueio de anexos de risco no gateway (ISO, IMG, VHD, LNK, HTA, scripts).

Cada controle aplicado deve ser **testado** com o teste correspondente da tabela acima: um controle sem teste é uma
suposição.

## Teste seu conhecimento

1. Por que contêineres como ISO eram populares entre atacantes?
2. Que comportamento genérico pega a maioria das cadeias de entrega, independentemente do formato?
3. Como testar se o bloqueio de macros por MOTW está funcionando?

<details markdown="1">
<summary>Respostas</summary>

1. Porque, em versões antigas do Windows, os arquivos dentro da imagem montada não recebiam o *Mark of the Web*,
   contornando avisos e o bloqueio de macros.
2. Aplicações de usuário (Office, navegador, leitor de PDF, e-mail) gerando interpretadores ou LOLBins, e execução a
   partir de pastas de usuário ou unidades montadas.
3. Baixando pela internet, no laboratório, um documento com macro inofensiva e verificando se o Office bloqueia a
   execução e se o arquivo tem o `Zone.Identifier` com `ZoneId=3`.

</details>

---
title: "Memória avançada: tipos de injeção, process hollowing, rootkits e linha do tempo"
icone: microchip
date: 2026-12-10 20:20:00 -0300
categories: [Blue Team, N3]
tags: [blue team, forense, memória, volatility, injeção, rootkit]
description: "Indo além do básico do Volatility 3: como cada tipo de injeção aparece na memória, como confirmar process hollowing, sinais de rootkit no kernel, registro e credenciais na RAM, linha do tempo da memória e análise de Linux."
image:
  path: /assets/img/posts/memoria-avancada-injecao-rootkits.webp
  alt: "Capa: Memória avançada: tipos de injeção, process hollowing, rootkits e linha do tempo"
---

A aula de [forense de memória](/posts/forense-de-memoria-volatility/) do N2 mostrou o roteiro básico: árvore de
processos, conexões, `malfind`. No N3 você precisa **explicar** o que encontrou: que técnica de injeção foi usada,
se há um rootkit escondendo coisas no kernel, quando cada evento aconteceu. Isso muda a contenção (um rootkit no
kernel exige reconstrução) e o relatório.

## Como cada técnica de injeção aparece

| Técnica (ATT&CK) | Como funciona | Rastro na memória | Plugins |
|---|---|---|---|
| **DLL injection clássica** (T1055.001) | Força o processo a carregar uma DLL do disco | DLL estranha na lista de módulos, caminho em pasta de usuário | `dlllist`, `ldrmodules` |
| **DLL reflexiva** | Carrega a DLL direto da memória, sem arquivo e sem registrar o módulo | Região `PAGE_EXECUTE_READWRITE` com `MZ`, ausente das listas de módulos | `malfind`, `vadinfo` |
| **Process hollowing** (T1055.012) | Cria um processo legítimo suspenso, troca a imagem pelo malware, retoma | Processo com nome legítimo cuja imagem na memória não corresponde ao arquivo; região privada onde deveria haver arquivo mapeado | `hollowprocesses` (versões recentes), `ldrmodules`, `vadinfo` |
| **Thread hijacking e APC** (T1055.003, T1055.004) | Desvia uma thread existente para o código injetado | Thread cujo endereço inicial está em memória privada, não em um módulo | `threads`, `malfind` |
| **Shellcode simples** | Copia código e cria thread remota | Região executável pequena sem `MZ` | `malfind` |

Na telemetria, várias dessas técnicas também geram Sysmon 8 (*CreateRemoteThread*), 10 (acesso a processo com
direitos de escrita) e 25 (adulteração de processo). Cruze sempre memória e logs.

### Confirmando process hollowing

1. O processo tem nome e caminho legítimos (`svchost.exe`, `RegAsm.exe`, `notepad.exe`), mas comportamento
   estranho: pai incomum, conexão externa, linha de comando sem os argumentos de sempre.
2. No `ldrmodules`, o executável principal aparece com inconsistências entre as listas (`InLoad`, `InInit`,
   `InMem`) ou não corresponde ao arquivo mapeado.
3. No `vadinfo`, a região do endereço base da imagem é **privada** (sem arquivo), em vez de mapeada do `.exe`.
4. Extraia a região (`windows.vadinfo --dump --address ...` ou `windows.pslist --dump`) e compare o hash com o
   executável original do sistema: serão diferentes.

```bash
vol -f srv.raw windows.ldrmodules --pid 2944
vol -f srv.raw windows.vadinfo --pid 2944 | head -30
vol -f srv.raw -o saida/ windows.malfind --pid 2944 --dump
```

## Sinais de rootkit no kernel

Rootkits de kernel (drivers maliciosos) escondem processos, arquivos e conexões interceptando estruturas do
sistema. Plugins úteis:

| Plugin | O que procura |
|---|---|
| `windows.modules` x `windows.modscan` | Driver presente na varredura, mas ausente da lista oficial (escondido) |
| `windows.driverscan` | Objetos de driver, inclusive de drivers descarregados ou ocultos |
| `windows.ssdt` | Entradas da tabela de chamadas de sistema apontando para fora de `ntoskrnl`/`win32k` |
| `windows.callbacks` | Rotinas registradas para ser avisadas de criação de processos, carregamento de imagens e registro: drivers estranhos aqui são suspeitos |
| `windows.psscan` x `windows.pslist` | Processo escondido da lista oficial |

Hoje é mais comum o atacante **trazer um driver legítimo e vulnerável** (*BYOVD*) para desligar o EDR a partir do
kernel. Na memória, o driver aparece com nome conhecido; na telemetria, Sysmon 6 (*driver loaded*) mostra o
carregamento. Compare os hashes com a lista pública do projeto [LOLDrivers](https://www.loldrivers.io/).

> Rootkit de kernel confirmado muda a resposta: não dá para confiar no sistema operacional para limpar a si
> mesmo. A máquina deve ser **reconstruída**, não "limpa".
{: .prompt-danger }

## Registro, contexto de segurança e credenciais

A memória contém o registro carregado e o contexto de cada processo:

```bash
vol -f ws.raw windows.registry.hivelist
vol -f ws.raw windows.registry.printkey --key "Software\Microsoft\Windows\CurrentVersion\Run"
vol -f ws.raw windows.getsids --pid 5120        # com que usuário e grupos o processo roda
vol -f ws.raw windows.privileges --pid 5120     # privilégios habilitados (SeDebugPrivilege é alerta)
vol -f ws.raw windows.envars --pid 5120         # variáveis de ambiente
```

O `SeDebugPrivilege` habilitado em um processo que não é ferramenta de administração costuma indicar preparação
para ler a memória de outros processos, como o LSASS.

Sobre credenciais: se o atacante teve acesso ao LSASS, considere comprometidas **todas** as credenciais de
usuários que tinham sessão naquela máquina. A análise da memória serve para confirmar o acesso (quem abriu o LSASS,
quando), não para recuperar senhas.

## Linha do tempo da memória

O plugin `timeliner` junta os horários de várias estruturas (criação e fim de processos, conexões, chaves de
registro, threads) em uma linha do tempo única:

```bash
vol -r csv -f srv.raw timeliner.Timeliner > timeline_memoria.csv
```

Combine com a super linha do tempo do disco (aula de [forense de disco](/posts/forense-de-disco-windows/)) e com
os logs do SIEM. A memória costuma preencher os buracos: o processo que existiu só por alguns minutos e não deixou
arquivo.

## Memória de Linux

O Volatility 3 analisa Linux desde que exista a tabela de símbolos do kernel exato da máquina (gerada com
`dwarf2json` a partir do kernel com símbolos de depuração). Plugins mais usados:

| Plugin | Uso |
|---|---|
| `linux.pslist`, `linux.pstree` | Processos |
| `linux.bash` | Comandos digitados no bash, recuperados da memória |
| `linux.lsof`, `linux.sockstat` | Arquivos e conexões abertas |
| `linux.malfind` | Regiões de código injetado |
| `linux.lsmod`, `linux.check_modules` | Módulos de kernel e módulos escondidos |
| `linux.check_syscall` | Chamadas de sistema desviadas (rootkit) |

## Escrevendo a conclusão

Um achado de memória bem escrito diz **o que**, **como sabemos** e **o que significa**:

> No processo `RegAsm.exe` (PID 2944), a região do endereço base da imagem é memória privada, com cabeçalho `MZ`,
> e o hash da região extraída difere do `RegAsm.exe` original (anexo M-04). O processo foi criado por
> `wscript.exe` e mantinha conexão com 198.51.100.77:443. **Avaliação:** quase certo que se trata de process
> hollowing (T1055.012) usado para esconder o malware dentro de um binário legítimo do .NET.

## Teste seu conhecimento

1. Como diferenciar, na memória, uma DLL injetada da forma clássica de uma DLL reflexiva?
2. Que sinais confirmam process hollowing?
3. Por que um rootkit de kernel confirmado exige reconstruir a máquina?

<details markdown="1">
<summary>Respostas</summary>

1. A clássica é carregada do disco e aparece nas listas de módulos (`dlllist`, `ldrmodules`) com um caminho. A
   reflexiva não tem arquivo nem registro nas listas: aparece só como região executável com `MZ` no `malfind`.
2. Nome e caminho legítimos com comportamento estranho, inconsistências no `ldrmodules`, região da imagem privada
   em vez de mapeada do arquivo, e hash da imagem extraída diferente do executável original.
3. Porque o rootkit controla o próprio sistema operacional e pode esconder ou recriar componentes. Nenhuma limpeza
   feita por esse sistema é confiável.

</details>

---
title: "Forense de memória com Volatility 3: processos, conexões e código injetado"
icone: memory
date: 2026-12-10 18:10:00 -0300
categories: [Blue Team, N2]
tags: [blue team, forense, dfir, memória, volatility]
description: "Por que analisar a RAM, como instalar o Volatility 3, os plugins que respondem 90% das perguntas e um roteiro de análise do dump à conclusão, com os sinais de processo falso, oculto e injetado."
image:
  path: /assets/img/posts/forense-de-memoria-volatility.webp
  alt: "Capa: Forense de memória com Volatility 3: processos, conexões e código injetado"
---

Malware moderno tenta não tocar o disco: roda a partir do PowerShell, injeta código em processos legítimos,
decifra a configuração só na memória. O disco mostra pouco, mas a **RAM** mostra o que estava rodando de verdade
no momento da coleta: processos (inclusive os escondidos), conexões, linhas de comando, DLLs, regiões de código
injetado. A ferramenta padrão para isso é o **Volatility 3**, gratuita e open source.

A coleta do dump foi vista na aula de [coleta de evidências](/posts/coleta-de-evidencias-kape-velociraptor/).

## Instalação

```bash
python3 -m venv ~/vol3 && source ~/vol3/bin/activate
pip install volatility3
vol -h | head
```

Para dumps do Windows, o Volatility baixa sozinho as tabelas de símbolos da Microsoft na primeira execução
(precisa de internet ou de um pacote de símbolos offline). Para Linux, é preciso gerar a tabela de símbolos do
kernel exato da máquina, com o `dwarf2json`. É mais trabalhoso; prefira treinar primeiro com Windows.

## Os plugins essenciais

| Plugin | Mostra | Pergunta que responde |
|---|---|---|
| `windows.info` | Versão do sistema, data da coleta | O dump é válido? De quando é? |
| `windows.pslist` | Processos pela lista oficial do kernel | O que estava rodando? |
| `windows.pstree` | Os mesmos processos em árvore | Quem abriu quem? |
| `windows.psscan` | Processos achados varrendo a memória | Algum processo foi **escondido** ou já terminou? |
| `windows.cmdline` | Linha de comando de cada processo | Com que argumentos rodou? |
| `windows.netscan` | Conexões e portas, com o processo dono | Quem falava com a internet? |
| `windows.dlllist` | DLLs carregadas por processo | Alguma DLL de pasta estranha? |
| `windows.malfind` | Regiões de memória executáveis e graváveis, sem arquivo por trás | Houve **injeção de código**? |
| `windows.svcscan` | Serviços | Serviço malicioso instalado? |
| `windows.handles` | Arquivos, chaves e mutexes abertos | Que mutex o malware criou? |
| `windows.filescan` + `windows.dumpfiles` | Arquivos em cache na memória | Posso extrair o executável? |
| `windows.vadyarascan` | Varre a memória dos processos com regras YARA | Há uma família conhecida aqui? |

```bash
vol -f WS-0142.raw windows.info
vol -f WS-0142.raw windows.pstree
vol -f WS-0142.raw windows.netscan
vol -f WS-0142.raw windows.cmdline --pid 4312
vol -f WS-0142.raw windows.malfind --pid 4312
vol -f WS-0142.raw -o saida/ windows.pslist --pid 4312 --dump   # extrai o executável do processo
```

> Use `-r csv` (ou `-r json`) para gerar saída em formato tabular e analisar no Timeline Explorer, em planilha
> ou no SIEM. Exemplo: `vol -r csv -f WS-0142.raw windows.netscan > netscan.csv`.
{: .prompt-tip }

## Como reconhecer o anormal

Conhecer o **normal** do Windows é metade da análise. Alguns fatos que todo analista deve saber:

| Processo | Normal | Suspeito |
|---|---|---|
| `System` (PID 4) | Pai de `smss.exe` | Qualquer outro filho estranho |
| `smss.exe` | Uma instância persistente, em `System32` | Várias instâncias persistentes |
| `wininit.exe` | Pai de `services.exe` e `lsass.exe` | Pai diferente ou caminho fora de `System32` |
| `services.exe` | Pai de todos os `svchost.exe` | `svchost.exe` com outro pai |
| `lsass.exe` | **Uma** instância, filha de `wininit.exe`, sem filhos | Duas instâncias ou filho de outro processo |
| `svchost.exe` | Sempre com `-k <grupo>` na linha de comando | Sem `-k`, ou rodando de `AppData` |
| `explorer.exe` | Um por usuário logado, pai dos programas do usuário | Abrindo conexões para IPs externos |

Sinais clássicos:

- **Nome falso:** `scvhost.exe`, `lsasss.exe`, `svchost.exe` em `C:\Users\Public`.
- **Processo oculto:** aparece no `psscan` e não no `pslist` (o rootkit tirou da lista oficial).
- **Injeção:** o `malfind` mostra região com proteção `PAGE_EXECUTE_READWRITE` começando com `MZ` (um
  executável inteiro dentro da memória de outro processo) ou com código, sem arquivo associado.
- **Conexão estranha:** `rundll32.exe`, `notepad.exe` ou `svchost.exe` com conexão estabelecida para IP externo
  em porta incomum.

> O `malfind` gera **falsos positivos** com navegadores, .NET e outros programas que geram código em tempo de
> execução (JIT). O achado só pesa quando combina com outro sinal: processo que não deveria ter rede, pai
> estranho, conteúdo `MZ`.
{: .prompt-warning }

## Roteiro de análise

1. **Valide o dump** com `windows.info` e anote a data da coleta.
2. **Árvore de processos** (`pstree`): procure pais e filhos estranhos, caminhos fora do padrão, nomes parecidos
   com os do sistema.
3. **Compare** `pslist` e `psscan`: o que só aparece no segundo?
4. **Rede** (`netscan`): conexões externas e o processo dono. Cruze os IPs com os logs do firewall e do proxy.
5. **Linhas de comando** (`cmdline`) dos processos suspeitos: Base64, URLs, caminhos temporários.
6. **Injeção** (`malfind`) nos processos suspeitos e nos alvos comuns de injeção (`explorer.exe`,
   `svchost.exe`, `rundll32.exe`).
7. **Extraia** executáveis e regiões injetadas para análise (hash, sandbox, YARA), seguindo a aula de
   [análise de malware](/posts/analise-de-malware-basica/).
8. **Linha do tempo:** junte os horários de criação dos processos com a linha do tempo do disco e dos logs.

### Exemplo resumido

```text
pstree:   WINWORD.EXE (2210) → powershell.exe (4312) → rundll32.exe (5120)
cmdline:  rundll32.exe C:\Users\maria\AppData\Local\Temp\upd.dll,Start
netscan:  rundll32.exe 5120 → 198.51.100.77:443 ESTABLISHED
malfind:  explorer.exe (1880) região 0x3a40000 PAGE_EXECUTE_READWRITE começando com MZ
```

Leitura: a macro do Word abriu o PowerShell, que carregou uma DLL de pasta temporária com o `rundll32`; ela fala
com o C2 e injetou código no `explorer.exe`, provavelmente para sobreviver caso o `rundll32` seja encerrado. O
próximo passo é extrair a DLL e a região injetada e procurar o mesmo comportamento no resto do parque.

## Outras ferramentas

- **MemProcFS:** monta o dump como um sistema de arquivos virtual. Navegar por pastas de processos é um jeito
  rápido de explorar.
- **Volatility 2:** ainda aparece em tutoriais antigos, com sintaxe diferente (`--profile=...`). Prefira o 3.

## Teste seu conhecimento

1. Um processo aparece no `psscan` e não no `pslist`. O que isso pode indicar?
2. Quais características do `lsass.exe` normal você confere na árvore de processos?
3. Por que um resultado do `malfind` sozinho não basta para concluir que houve injeção?

<details markdown="1">
<summary>Respostas</summary>

1. Que o processo foi escondido da lista oficial do kernel (técnica de rootkit) ou que ele já tinha terminado e a
   estrutura ainda estava na memória. A linha do tempo diferencia os dois casos.
2. Uma única instância, executando de `C:\Windows\System32`, com `wininit.exe` como pai e nenhum processo filho.
3. Porque programas legítimos que geram código em tempo de execução (navegadores, .NET, JIT) também criam regiões
   executáveis e graváveis. É preciso combinar com outros sinais, como conteúdo `MZ`, processo sem motivo para
   isso ou conexões suspeitas.

</details>

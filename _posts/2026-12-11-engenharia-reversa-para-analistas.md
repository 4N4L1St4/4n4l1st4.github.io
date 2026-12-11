---
title: "Engenharia reversa para analistas: formato PE, importações, empacotamento e assembly essencial"
icone: microscope
date: 2026-12-10 21:40:00 -0300
categories: [Blue Team, N3]
tags: [blue team, engenharia reversa, malware, pe, assembly, análise estática]
description: "O mínimo de engenharia reversa que um analista N3 precisa: estrutura de um executável do Windows, o que as importações revelam, como reconhecer empacotamento, e o assembly x86-64 suficiente para ler uma função."
image:
  path: /assets/img/posts/engenharia-reversa-para-analistas.webp
  alt: "Capa: Engenharia reversa para analistas: formato PE, importações, empacotamento e assembly essencial"
---

A aula de [análise de malware básica](/posts/analise-de-malware-basica/) do N1 mostrou reputação, strings e
sandbox. Muitas amostras, porém, chegam empacotadas, com strings cifradas e comportamento que só aparece em
condições específicas. A engenharia reversa é o que permite responder perguntas que a sandbox não responde:
**qual é o C2 de verdade? que comandos o malware aceita? existe um interruptor para desativá-lo?**

O objetivo do analista de Blue Team não é virar especialista em reversão, e sim saber o suficiente para
**extrair indicadores e comportamento** e saber quando chamar alguém mais especializado.

> Trabalhe sempre em uma **VM isolada**, sem rede ou com rede simulada (INetSim, FakeNet-NG), com snapshot limpo
> para restaurar. Amostras ficam compactadas com senha (convenção: `infected`) fora da VM.
{: .prompt-danger }

## O formato PE

Executáveis e DLLs do Windows seguem o formato **PE** (*Portable Executable*):

| Parte | O que contém | O que observar |
|---|---|---|
| Cabeçalho DOS (`MZ`) | Assinatura e ponteiro para o cabeçalho PE | `MZ` no início; o resto é herança |
| Cabeçalho PE / COFF | Arquitetura, data de compilação, características (EXE, DLL) | Data de compilação (pode ser falsificada); DLL que se diz EXE |
| Cabeçalho opcional | Ponto de entrada, endereço base, subsistema (gráfico ou console) | Ponto de entrada fora da seção de código |
| **Seções** | `.text` (código), `.data` e `.rdata` (dados), `.rsrc` (recursos), `.reloc` | Nomes estranhos (`UPX0`, `.xyz`), seção executável e gravável, tamanho em disco ≪ tamanho em memória |
| **Tabela de importações** | Funções de DLLs do Windows que o programa usa | O "currículo" do programa: diz muito sobre o que ele faz |
| Tabela de exportações | Funções que uma DLL oferece | Nomes usados pelo `rundll32` (ex.: `Start`, `DllRegisterServer`) |
| Recursos | Ícones, versões, às vezes outra carga escondida | Executável dentro de recurso, versão imitando a Microsoft |

## O que as importações revelam

Combinações de funções da API do Windows denunciam capacidades:

| Funções importadas | Capacidade provável |
|---|---|
| `VirtualAllocEx` + `WriteProcessMemory` + `CreateRemoteThread` | Injeção em outro processo |
| `CreateProcess` com `CREATE_SUSPENDED` + `NtUnmapViewOfSection` + `SetThreadContext` + `ResumeThread` | Process hollowing |
| `InternetOpen`, `InternetConnect`, `HttpSendRequest` ou `WinHttp*` | Comunicação HTTP (C2, download) |
| `RegSetValueEx` em chaves Run, `CreateService` | Persistência |
| `CryptEncrypt`, `BCryptEncrypt` + `FindFirstFile`/`FindNextFile` | Cifragem de arquivos (ransomware?) |
| `OpenProcess` + `MiniDumpWriteDump` | Dump de memória de outro processo (LSASS?) |
| `IsDebuggerPresent`, `CheckRemoteDebuggerPresent`, `GetTickCount` | Antidepuração e antissandbox |
| `SetWindowsHookEx`, `GetAsyncKeyState` | Captura de teclado |
| Quase nenhuma, só `LoadLibrary` e `GetProcAddress` | Importações escondidas: resolve tudo em tempo de execução (provável empacotamento) |

## Empacotamento e ofuscação

Um **packer** comprime ou cifra o executável original e adiciona um pequeno código que o restaura na memória ao
executar. Sinais:

- **entropia alta** (perto de 8) em uma seção: dado comprimido ou cifrado;
- poucas importações e poucas strings legíveis;
- seções com nomes de packers conhecidos (`UPX0`, `UPX1`) ou nomes aleatórios;
- seção com tamanho em disco muito menor que o tamanho virtual.

Packers comuns como o UPX podem ser desfeitos com a própria ferramenta (`upx -d`). Packers personalizados
exigem deixar o programa se desempacotar na memória e extrair a imagem (com um depurador ou com o dump de memória
visto em [memória avançada](/posts/memoria-avancada-injecao-rootkits/)).

## Assembly x86-64 essencial

Para ler o que um descompilador mostra, alguns conceitos bastam:

| Conceito | Resumo |
|---|---|
| Registradores | `rax` (retorno de função), `rcx`, `rdx`, `r8`, `r9` (os 4 primeiros argumentos no Windows x64), `rsp` (topo da pilha), `rip` (próxima instrução) |
| `mov a, b` | Copia `b` para `a` |
| `lea a, [b]` | Calcula um endereço (muito usado para apontar para strings) |
| `call função` | Chama uma função; o resultado volta em `rax` |
| `cmp` + `jz`/`jnz`/`je`/`jne` | Comparação e desvio: as decisões do programa |
| `xor eax, eax` | Zera o registrador |
| Laço com `xor byte ptr [...]` | Decodificação simples de strings com XOR, muito comum em malware |

Exemplo: o trecho abaixo, comum em malware, verifica se há um depurador e sai se houver.

```text
call    qword ptr [IsDebuggerPresent]
test    eax, eax          ; resultado é zero?
jnz     sair              ; se não for zero (há depurador), pula para o fim
lea     rcx, [url_cifrada]
call    decodifica_string ; segue o fluxo normal
```

Na prática, você vai ler mais o **pseudocódigo** do descompilador (Ghidra) do que o assembly puro. O assembly
serve para conferir quando o descompilador se confunde.

## Fluxo de trabalho

1. **Triagem:** hash, tipo real do arquivo, reputação, sandbox (aula de [sandboxes](/posts/sandboxes-de-malware/)).
2. **Estático:** cabeçalhos, seções, entropia, importações, strings, recursos (PEStudio, Detect It Easy).
3. **Desempacotar**, se necessário.
4. **Descompilar** e procurar: onde estão o C2, a chave de criptografia, a lista de comandos.
5. **Dinâmico controlado:** depurador para ver strings decifradas e valores em tempo de execução.
6. **Documentar** e gerar detecções: IOCs, regra YARA, comportamento para o SIEM (aula de
   [ferramentas de reversão](/posts/ferramentas-de-reversao-na-pratica/)).

## Teste seu conhecimento

1. Que combinação de importações sugere injeção em outro processo?
2. Cite dois sinais de que um executável está empacotado.
3. No Windows x64, onde ficam os quatro primeiros argumentos de uma função e onde volta o resultado?

<details markdown="1">
<summary>Respostas</summary>

1. `VirtualAllocEx`, `WriteProcessMemory` e `CreateRemoteThread` (ou equivalentes de mais baixo nível).
2. Entropia alta em uma seção, poucas importações e strings legíveis, seções com nomes de packers ou aleatórios, e
   tamanho em disco muito menor que o virtual.
3. Em `rcx`, `rdx`, `r8` e `r9`; o resultado volta em `rax`.

</details>

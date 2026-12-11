---
title: "Ferramentas de reversão na prática: PEStudio, capa, FLOSS, Ghidra, x64dbg e YARA"
icone: screwdriver-wrench
date: 2026-12-10 22:00:00 -0300
categories: [Blue Team, N3]
tags: [blue team, engenharia reversa, ghidra, x64dbg, yara, capa, floss, malware]
description: "Um fluxo de análise de uma amostra simples com as ferramentas gratuitas mais usadas, do estático ao depurador, a escrita de uma regra YARA a partir do que foi encontrado e um modelo de documentação técnica do malware."
image:
  path: /assets/img/posts/ferramentas-de-reversao-na-pratica.webp
  alt: "Capa: Ferramentas de reversão na prática: PEStudio, capa, FLOSS, Ghidra, x64dbg e YARA"
---

Esta aula segue o fluxo da [introdução à engenharia reversa](/posts/engenharia-reversa-para-analistas/) usando as
ferramentas gratuitas que formam o kit básico. A **FLARE-VM**, da Mandiant, instala quase todas elas de uma vez em
uma VM Windows de análise; a **REMnux** é a equivalente em Linux.

## O kit

| Ferramenta | Para quê |
|---|---|
| **PEStudio** | Visão geral do PE: indicadores, importações marcadas como suspeitas, seções, entropia, recursos |
| **Detect It Easy** (DIE) | Identifica compilador, linguagem e packer |
| **FLOSS** (Mandiant) | Extrai strings comuns e também as **ofuscadas** que o programa monta em tempo de execução |
| **capa** (Mandiant) | Lista as **capacidades** do executável ("cria processo", "injeta código", "cifra com AES") e as mapeia no ATT&CK |
| **Ghidra** (NSA) | Desmontador e **descompilador**: transforma o código de máquina em pseudocódigo C |
| **x64dbg** | Depurador: executa passo a passo, mostra memória e registradores |
| **dnSpy / ILSpy** | Descompiladores de .NET: código C# quase original |
| **CyberChef** | "Canivete" para decodificar Base64, XOR, compressão, hexadecimal |
| **YARA** | Regras para identificar arquivos e memória por padrões |

## Fluxo com uma amostra simples

**Cenário:** `atualizador.exe`, recebido como anexo, com detecção genérica no VirusTotal.

### 1. Triagem estática

```bash
# no REMnux ou com as ferramentas no PATH
sha256sum atualizador.exe
diec atualizador.exe              # Detect It Easy: compilador e packer
capa atualizador.exe              # capacidades e técnicas ATT&CK
floss --only static decoded stack -- atualizador.exe > strings.txt
```

O `capa` informa, por exemplo: *"receive data (T1105)", "persist via Run registry key (T1547.001)", "encode
data using XOR"*. O FLOSS mostra uma string decodificada `hxxp://198.51.100.23/gate.php` que não aparecia no
`strings` comum. Já temos o C2 e a persistência sem executar nada.

### 2. Ghidra: entender a lógica

1. Crie um projeto, importe a amostra e deixe a análise automática rodar.
2. Em **Search → For Strings** ou na janela *Defined Strings*, procure textos interessantes; dê dois cliques e use
   **References → Show References to** para achar quem usa a string.
3. Em **Symbol Tree → Imports**, veja as funções importadas (`InternetOpenA`, `RegSetValueExA`) e siga as
   referências até o código que as chama.
4. No painel **Decompile**, renomeie variáveis e funções (tecla `L`) conforme entende: `FUN_00401a20` vira
   `decodifica_xor`. Comentários (`;`) ajudam a lembrar.

A rotina de decodificação costuma ser um laço curto:

```c
for (i = 0; i < tamanho; i++) {
    buffer[i] = dados[i] ^ 0x5A;      /* XOR com chave de 1 byte */
}
```

Com a chave (`0x5A`), o **CyberChef** decodifica todas as strings cifradas: receita *From Hex* → *XOR (key 5A)*.

### 3. x64dbg: confirmar em execução

Quando a lógica é complicada, deixe o próprio malware decodificar:

1. Abra a amostra no x64dbg (na VM isolada, com snapshot).
2. Coloque *breakpoints* nas APIs de interesse: na barra de comando, `bp InternetConnectA` e `bp VirtualAlloc`.
3. Execute (`F9`). Quando parar em `InternetConnectA`, o segundo argumento (`rdx` no x64) aponta para o nome do
   servidor já decodificado.
4. Em `VirtualAlloc`, acompanhe o endereço retornado (`rax`): se o malware escrever ali um `MZ`, é a carga
   desempacotada. Faça o dump da região para análise.

### 4. .NET é mais fácil

Se o DIE indicar .NET, abra no **dnSpy** ou **ILSpy**: o código C# aparece quase como foi escrito. Muitos stealers
e RATs comuns são .NET. Se estiver ofuscado, ferramentas como o **de4dot** removem parte da ofuscação.

## Escrevendo a regra YARA

Com o que foi achado, escreva uma regra que pegue a família, não só a amostra. Combine strings características
(inclusive a rotina de decodificação em bytes) e condições estruturais:

```text
import "pe"

rule Loader_Fatura_XOR5A
{
    meta:
        author = "4n4l1st4"
        description = "Loader da campanha de fatura falsa: decodificação XOR 0x5A e persistência em Run"
        date = "2026-12-10"
        tlp = "CLEAR"

    strings:
        $gate   = "/gate.php" ascii wide
        $run    = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $mutex  = "Global\\AtlzSvcMtx" ascii wide
        $xorlp  = { 80 34 ?? 5A 4? FF C? }     // xor byte ptr [reg+reg], 0x5A ; inc reg

    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and
        pe.imports("wininet.dll", "InternetConnectA") and
        2 of ($gate, $run, $mutex) and $xorlp
}
```

Teste contra a amostra e contra um conjunto grande de arquivos **legítimos** (pasta `System32`, instaladores
comuns) para medir falsos positivos:

```bash
yara -r -s regra.yar amostras/
yara -r regra.yar /mnt/windows/System32/ | head
```

> O padrão em bytes acima é ilustrativo. Em uma regra real, copie os bytes exatos da rotina encontrada no
> Ghidra e use curingas (`??`) só onde os registradores ou endereços variam.
{: .prompt-info }

## Documentação técnica do malware

Toda análise termina em um documento curto e padronizado, guardado na plataforma de CTI:

| Seção | Conteúdo |
|---|---|
| Identificação | Hashes (SHA-256, imphash), nome, tamanho, tipo, data da análise |
| Resumo | O que é, o que faz, como chegou, nível de ameaça |
| Capacidades | Lista com técnicas ATT&CK (o `capa` ajuda) |
| Persistência | Mecanismo e local exatos |
| Comunicação | C2, protocolo, formato das mensagens, *user-agent*, intervalo |
| Configuração | Chaves, campanha, alvos, se extraídos |
| Detecção | Regra YARA, regras Sigma, consultas de hunting, IOCs com validade |
| Remoção | Passos para limpar (ou recomendação de reconstrução) |
| Referências | Relatórios públicos da família, se houver |

## Teste seu conhecimento

1. Que vantagem o FLOSS tem sobre o comando `strings` comum?
2. Como o depurador ajuda a obter o endereço do C2 quando a decodificação é complexa?
3. Por que testar a regra YARA contra arquivos legítimos antes de usá-la?

<details markdown="1">
<summary>Respostas</summary>

1. Ele também recupera strings montadas ou decodificadas em tempo de execução (na pilha ou por rotinas de
   decodificação), que não aparecem em texto puro no arquivo.
2. Parando a execução em APIs de rede como `InternetConnectA`, onde o argumento já contém o servidor decodificado
   pelo próprio malware.
3. Para medir falsos positivos. Uma regra que dispara em arquivos do sistema gera alertas inúteis e pode levar a
   ações erradas, como apagar arquivos legítimos.

</details>

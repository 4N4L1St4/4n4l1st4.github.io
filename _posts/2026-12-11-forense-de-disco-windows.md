---
title: "Forense de disco no Windows: artefatos que provam execução, acesso e exclusão"
icone: hard-drive
date: 2026-12-10 18:00:00 -0300
categories: [Blue Team, N2]
tags: [blue team, forense, dfir, windows, prefetch, mft, timestomping, autopsy]
description: "Os artefatos do Windows que respondem o que rodou, o que foi aberto e o que foi apagado, como detectar timestomping, as ferramentas de Eric Zimmerman, a super linha do tempo e um laboratório com Autopsy."
image:
  path: /assets/img/posts/forense-de-disco-windows.webp
  alt: "Capa: Forense de disco no Windows: artefatos que provam execução, acesso e exclusão"
---

Logs podem ter sido apagados ou nunca ter existido. O disco quase sempre guarda mais do que parece: o Windows
registra, para o próprio funcionamento, quais programas rodaram, quais arquivos foram abertos e quais pastas
foram visitadas. Saber **qual artefato prova o quê** é a base da forense de disco.

## Etapas de uma análise

1. **Identificação:** o que precisa ser respondido? ("Como o atacante entrou?", "O arquivo X foi copiado?")
2. **Preservação:** imagem ou coleta de triagem, com hash e cadeia de custódia
   (veja [coleta de evidências](/posts/coleta-de-evidencias-kape-velociraptor/)).
3. **Análise:** processar os artefatos e montar a linha do tempo.
4. **Documentação:** cada conclusão ligada à evidência que a sustenta.

## O que rodou: artefatos de execução

| Artefato | Local | O que mostra | Cuidado |
|---|---|---|---|
| **Prefetch** | `C:\Windows\Prefetch\*.pf` | Programa executado, quantas vezes, até 8 últimas execuções, arquivos usados | Desligado por padrão no Windows Server |
| **Amcache** | `C:\Windows\AppCompat\Programs\Amcache.hve` | Programas presentes ou executados, com caminho e SHA-1 | Presença nem sempre é execução |
| **Shimcache** (AppCompatCache) | Hive `SYSTEM` | Executáveis que o sistema "viu" | No Windows 10 e 11, **não** prova execução |
| **BAM** | `SYSTEM\...\Services\bam\State\UserSettings\<SID>` | Último horário de execução por usuário | Guarda poucos dias |
| **UserAssist** | `NTUSER.DAT` | Programas abertos pela interface gráfica, com contagem | Valores codificados em ROT13 |
| **SRUM** | `C:\Windows\System32\sru\SRUDB.dat` | Uso de rede e CPU **por programa**, por hora, por 30 a 60 dias | Ótimo para achar exfiltração |
| **Logs** | Security 4688, Sysmon 1 | Processo criado, com linha de comando | Só se estavam habilitados |

## O que foi aberto: artefatos de acesso

| Artefato | O que mostra |
|---|---|
| **Arquivos LNK** (`...\AppData\Roaming\Microsoft\Windows\Recent`) | Arquivo aberto, caminho original (inclusive em pendrive e rede), datas e número de série do volume |
| **Jump Lists** | Arquivos recentes por aplicativo |
| **ShellBags** (`NTUSER.DAT`, `UsrClass.dat`) | Pastas navegadas no Explorer, mesmo que já não existam |
| **RecentDocs, OpenSaveMRU** | Documentos recentes e arquivos escolhidos em janelas "Abrir/Salvar" |
| **Histórico dos navegadores** | Downloads, sites visitados, inclusive o site de onde veio o malware |

## O que foi criado, alterado ou apagado: o sistema de arquivos

- **`$MFT`:** uma entrada por arquivo, com nome, tamanho e datas. Arquivos apagados continuam na tabela, marcados
  como livres, até a entrada ser reutilizada.
- **`$UsnJrnl:$J`:** o diário de mudanças: criação, renomeação, exclusão, com horário. Mostra que
  `dados.7z` foi criado e apagado, mesmo que o arquivo não exista mais.
- **Lixeira** (`$Recycle.Bin`): o arquivo `$I` guarda o nome original e a data da exclusão; o `$R` guarda o conteúdo.

### Arquivos apagados

Apagar marca o espaço como livre; o conteúdo fica até ser sobrescrito. Em HDs, a recuperação costuma
funcionar. Em **SSDs com TRIM**, o controlador limpa os blocos logo depois, e a recuperação do conteúdo
raramente funciona. Mesmo assim, o `$MFT` e o `$UsnJrnl` provam que o arquivo existiu.

### Timestomping

Atacantes alteram as datas de um arquivo para ele parecer antigo e legítimo (T1070.006). O NTFS guarda dois
conjuntos de datas para cada arquivo:

- `$STANDARD_INFORMATION` (SI): o que o Explorer mostra, fácil de alterar por API;
- `$FILE_NAME` (FN): atualizado pelo kernel, difícil de alterar.

Sinais de timestomping:

- data de criação no SI **anterior** à do FN;
- frações de segundo zeradas no SI (ferramentas costumam gravar só segundos inteiros);
- arquivo "de 2019" que aparece no `$UsnJrnl` sendo criado ontem.

O MFTECmd marca esses casos nas colunas `SI<FN` e `uSecZeros`.

## As ferramentas de Eric Zimmerman

Gratuitas e padrão na área. Cada uma processa um artefato e gera CSV:

```powershell
PECmd.exe   -d E:\coleta\C\Windows\Prefetch --csv E:\saida
MFTECmd.exe -f "E:\coleta\C\`$MFT" --csv E:\saida
MFTECmd.exe -f "E:\coleta\C\`$Extend\`$UsnJrnl`$J" --csv E:\saida
AmcacheParser.exe -f E:\coleta\C\Windows\AppCompat\Programs\Amcache.hve --csv E:\saida
AppCompatCacheParser.exe -f E:\coleta\C\Windows\System32\config\SYSTEM --csv E:\saida
LECmd.exe -d E:\coleta\C\Users --csv E:\saida
SBECmd.exe -d E:\coleta\C\Users --csv E:\saida
RECmd.exe -d E:\coleta\C --bn BatchExamples\Kroll_Batch.reb --csv E:\saida
SrumECmd.exe -d E:\coleta\C --csv E:\saida
```

Abra os CSVs no **Timeline Explorer**, que filtra e agrupa milhões de linhas sem travar. O módulo `!EZParser` do
KAPE executa todas elas de uma vez.

> No PowerShell, o `$` em `$MFT` precisa do acento grave antes (`` `$MFT ``), senão vira uma variável vazia. No
> `cmd.exe` não é preciso.
{: .prompt-tip }

## Super linha do tempo

Juntar todos os artefatos em uma só linha do tempo mostra a sequência do ataque. O **Plaso** (log2timeline) faz
isso a partir de uma imagem ou de uma pasta de coleta:

```bash
log2timeline.py --storage-file caso.plaso /evidencias/WS-0142.E01
psort.py -o dynamic -w timeline.csv caso.plaso "date > '2026-12-09 00:00:00' AND date < '2026-12-11 00:00:00'"
```

Uma linha do tempo de máquina tem milhões de eventos. Comece por um horário âncora (o alerta) e olhe 30 minutos
antes e depois.

## Laboratório com Autopsy

O **Autopsy** é uma interface gráfica gratuita sobre o The Sleuth Kit. Bom para aprender:

1. Crie uma VM Windows de análise **sem rede** (ou só com rede interna) e instale o Autopsy.
2. Baixe uma imagem pública de treino, por exemplo do projeto [CFReDS do NIST](https://cfreds.nist.gov/) ou do
   [Digital Corpora](https://digitalcorpora.org/). Confira o hash publicado.
3. No Autopsy: *New Case* → *Add Data Source* → *Disk Image* e ative os módulos de ingestão (*Recent Activity*,
   *Hash Lookup*, *File Type Identification*, *Keyword Search*).
4. Responda às perguntas do caso usando as abas *Deleted Files*, *Web History*, *Recent Documents* e a *Timeline*.

## Teste seu conhecimento

1. Um executável aparece no Shimcache de uma máquina Windows 11. Isso prova que ele foi executado?
2. Como mostrar que `dados.7z` existiu e foi apagado se o arquivo não pode ser recuperado?
3. Cite dois sinais de timestomping.

<details markdown="1">
<summary>Respostas</summary>

1. Não. No Windows 10 e 11 o Shimcache indica que o sistema viu o arquivo, não que ele rodou. Para provar
   execução, combine com Prefetch, Amcache, BAM, SRUM ou logs de processo.
2. Pelo `$UsnJrnl` (registros de criação e exclusão com horário), pela entrada antiga no `$MFT` e, se passou pela
   lixeira, pelo arquivo `$I`. LNK e Jump Lists também podem mostrar que ele foi aberto.
3. Data de criação do `$STANDARD_INFORMATION` anterior à do `$FILE_NAME`; frações de segundo zeradas; data
   "antiga" contrariada pelo `$UsnJrnl` ou por outros artefatos.

</details>

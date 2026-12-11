---
title: "Coleta de evidências em endpoints: ordem de volatilidade, KAPE e Velociraptor"
icone: box-archive
date: 2026-12-10 17:50:00 -0300
categories: [Blue Team, N2]
tags: [blue team, forense, dfir, kape, velociraptor, cadeia de custódia]
description: "O que coletar primeiro e por quê, coleta de memória, triagem rápida com KAPE e com o coletor offline do Velociraptor, hash e cadeia de custódia, e onde fica o Redline hoje."
image:
  path: /assets/img/posts/coleta-de-evidencias-kape-velociraptor.webp
  alt: "Capa: Coleta de evidências em endpoints: ordem de volatilidade, KAPE e Velociraptor"
---

Quando um incidente é confirmado, a tentação é limpar a máquina rápido. Só que a máquina **é a evidência**.
Sem coleta, você perde a chance de saber como o atacante entrou, o que fez e se ainda está em outro lugar. A boa
notícia é que não é preciso uma imagem completa de disco para a maior parte das investigações: uma **coleta de
triagem** bem feita, em minutos, responde quase tudo.

## Ordem de volatilidade

A RFC 3227 define a regra: colete primeiro o que desaparece primeiro.

| Ordem | Evidência | Some quando |
|---|---|---|
| 1 | Memória RAM: processos, conexões, chaves, comandos | A máquina desliga ou reinicia |
| 2 | Estado da rede: conexões abertas, cache ARP e DNS | Em minutos |
| 3 | Processos em execução e arquivos abertos | O processo termina |
| 4 | Arquivos temporários, logs que giram rápido | Horas a dias |
| 5 | Disco: artefatos do sistema, registro, logs | Ao sobrescrever ou reinstalar |
| 6 | Backups e logs centralizados | Conforme a retenção |

> **Não desligue a máquina** para "parar o ataque" antes de coletar a memória. Isole pela rede (EDR ou porta do
> switch). Desligar apaga a evidência mais rica e pode disparar rotinas destrutivas de alguns malwares.
{: .prompt-danger }

## Coletando a memória

Ferramentas gratuitas e comuns: **WinPmem**, **Magnet RAM Capture** e **DumpIt** no Windows; **AVML** e
**LiME** no Linux. Rode a partir de um **pendrive ou compartilhamento de coleta**, nunca gravando no disco que
você está investigando, e anote a hora exata.

```powershell
# Windows, com WinPmem, gravando no disco externo E:
E:\ferramentas\winpmem_mini_x64.exe E:\coleta\WS-0142_memoria.raw

# hash do arquivo, para a cadeia de custódia
Get-FileHash E:\coleta\WS-0142_memoria.raw -Algorithm SHA256
```

```bash
# Linux, com AVML (binário estático), gravando em mídia montada em /mnt/coleta
sudo /mnt/coleta/avml /mnt/coleta/srv-web01_memoria.lime
sha256sum /mnt/coleta/srv-web01_memoria.lime
```

Muitos EDRs também capturam a memória remotamente. A análise do arquivo é assunto da aula de
[forense de memória](/posts/forense-de-memoria-volatility/).

## Triagem de disco com KAPE

O **KAPE** (*Kroll Artifact Parser and Extractor*) faz duas coisas:

- **Targets:** copiam os artefatos que importam (registro, logs EVTX, Prefetch, Amcache, `$MFT`, `$UsnJrnl`,
  histórico de navegadores, tarefas agendadas), inclusive arquivos travados pelo sistema.
- **Modules:** processam o que foi copiado, quase sempre com as ferramentas de Eric Zimmerman, e geram CSVs
  prontos para análise.

O target **KapeTriage** cobre a maioria dos casos e leva poucos minutos:

```powershell
# coleta: copia os artefatos de C: para o disco de coleta, em um arquivo VHDX
.\kape.exe --tsource C: --tdest E:\coleta\%m --target KapeTriage --vhdx %m

# processamento (em outra máquina, depois de montar o VHDX como F:)
.\kape.exe --msource F:\ --mdest E:\analise\WS-0142 --module !EZParser
```

`%m` é substituído pelo nome da máquina. O módulo `!EZParser` roda as ferramentas de Eric Zimmerman em cada
artefato: o resultado é uma pasta de CSVs para abrir no *Timeline Explorer* ou carregar no SIEM.

> O KAPE é gratuito para uso interno, mas exige licença comercial quando usado por consultorias para atender
> clientes. Leia os termos antes de adotar.
{: .prompt-info }

## Triagem em escala com Velociraptor

Quando o escopo envolve dezenas de máquinas, coletar uma por uma não funciona. O **Velociraptor** resolve de dois
jeitos:

1. **Com agentes instalados:** você dispara uma coleta (*hunt*) para todas as máquinas de uma vez e recebe os
   resultados no servidor. Também faz perguntas ao vivo, como "quem tem este arquivo?" ou "quais tarefas
   agendadas existem?".
2. **Sem agentes (coletor offline):** no servidor, você gera um executável com os artefatos escolhidos (por
   exemplo, os mesmos alvos do KAPE). Esse executável roda na máquina suspeita, coleta tudo e grava um zip, que
   pode ser enviado automaticamente para um bucket ou compartilhamento.

Exemplo de pergunta ao vivo em VQL, listando tarefas agendadas que executam algo de pastas de usuário:

```sql
SELECT OSPath, Command, Arguments
FROM Artifact.Windows.System.TaskScheduler()
WHERE Command =~ "(?i)users|appdata|programdata|temp"
```

## Hash e cadeia de custódia

Evidência sem registro perde valor, principalmente se o caso for para a justiça ou para a seguradora. Para cada
item coletado, registre:

| Campo | Exemplo |
|---|---|
| Identificador | EV-2026-034-003 |
| Descrição | Memória RAM da estação WS-0142 |
| Origem | WS-0142, usuário logado: maria.souza |
| Coletado por / quando | Analista J. Lima, 11/12/2026 15:52 UTC |
| Ferramenta e versão | WinPmem mini x64 |
| Hash SHA-256 | `9f2c...e41a` |
| Armazenamento | Cofre de evidências, pasta 2026-034, acesso restrito |
| Transferências | Cada vez que muda de mãos: de quem, para quem, quando, por quê |

Trabalhe sempre em **cópias**. O original fica guardado, com o hash conferido a cada uso.

## E o Redline?

O **Redline**, da antiga FireEye, aparece em muitos cursos: é uma ferramenta gráfica que coleta e mostra
processos, conexões, registro e linha do tempo de uma máquina. Ainda serve para estudar, mas parou de evoluir.
Para trabalho real, a combinação **KAPE + ferramentas de Eric Zimmerman** (uma máquina) e **Velociraptor**
(muitas máquinas) é o padrão atual, gratuita e mantida.

## Teste seu conhecimento

1. Por que coletar a memória antes de desligar a máquina ou fazer a reimagem?
2. Qual a diferença entre os *targets* e os *modules* do KAPE?
3. Para que serve o hash na cadeia de custódia?

<details markdown="1">
<summary>Respostas</summary>

1. Porque a RAM guarda o que não está no disco: processos e injeções em memória, conexões abertas, comandos
   digitados, chaves e configurações de malware que só existem decifradas na memória. Tudo isso some ao desligar.
2. Targets copiam os artefatos brutos do sistema. Modules processam esses artefatos e geram saídas legíveis
   (CSV), geralmente com as ferramentas de Eric Zimmerman.
3. Para provar que a evidência não foi alterada desde a coleta: o hash calculado depois tem de ser igual ao
   registrado na hora da coleta.

</details>

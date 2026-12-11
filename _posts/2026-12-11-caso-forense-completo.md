---
title: "Caso forense completo: do instalador falso à exfiltração, passo a passo"
icone: magnifying-glass
date: 2026-12-10 20:50:00 -0300
categories: [Blue Team, N3]
tags: [blue team, forense, dfir, estudo de caso, linha do tempo]
description: "Um caso fictício e realista investigado de ponta a ponta: memória, disco, logs e rede se juntando em uma linha do tempo, com as perguntas, as evidências de cada conclusão, a erradicação e as detecções criadas."
image:
  path: /assets/img/posts/caso-forense-completo.webp
  alt: "Capa: Caso forense completo: do instalador falso à exfiltração, passo a passo"
---

Esta aula junta as ferramentas do N2 e do N3 em uma investigação única. O caso é fictício, mas montado com
técnicas comuns em incidentes reais. Leia como um exercício: antes de cada resposta, pense em **que evidência você
buscaria**.

## O alerta

> Segunda-feira, 09:12. O proxy alerta um upload de 1,8 GB da estação `WS-FIN-07` (área financeira) para um
> serviço de armazenamento em nuvem que a empresa não usa. O usuário é `ana.costa`.

**Perguntas iniciais:** o upload é legítimo? Se não for, como o atacante chegou lá, o que levou e onde mais está?

## Fase 1: preservar antes de agir

1. Confirmar rapidamente com o usuário? **Não ainda**: se for interno, alerta o responsável; se for externo, perde
   tempo. Primeiro, os dados.
2. Isolar `WS-FIN-07` pelo EDR (mantém o console) às 09:20.
3. Coletar a **memória** e uma triagem **KAPE** antes de qualquer limpeza (aula de
   [coleta](/posts/coleta-de-evidencias-kape-velociraptor/)), com hash e registro de custódia.

## Fase 2: memória

```text
pstree:   explorer.exe → AnyViewer_Setup.exe (encerrado) → ... 
          svchost.exe (PID 6120, pai: AnyViewer_Setup.exe!) → rclone.exe
netscan:  svchost.exe 6120 → 198.51.100.140:443 ESTABLISHED
cmdline:  svchost.exe sem "-k"; rclone.exe copy C:\Users\ana.costa\Documents remoto:bkp --transfers 8
malfind:  svchost.exe 6120: região PAGE_EXECUTE_READWRITE com MZ
```

**Leitura:** um `svchost.exe` sem `-k` e filho de um instalador é falso ou foi esvaziado (*hollowing*). A análise
com `ldrmodules` e `vadinfo` (aula de [memória avançada](/posts/memoria-avancada-injecao-rootkits/)) mostra imagem
em memória privada: **process hollowing**. O `rclone` foi usado para a exfiltração.

## Fase 3: disco e artefatos

| Pergunta | Artefato | Achado |
|---|---|---|
| De onde veio o instalador? | Histórico do navegador + `Zone.Identifier` | Baixado em **sexta, 16:47**, de `anyviewer-download[.]com`, após busca por "acesso remoto gratuito"; o site apareceu como anúncio patrocinado |
| Ele foi executado? | Prefetch, Amcache | `ANYVIEWER_SETUP.EXE` executado sexta às 16:49; SHA-1 no Amcache |
| O que ele deixou? | `$MFT`, `$UsnJrnl`, Sysmon 11 | `C:\ProgramData\SysCache\svc.dll` criado às 16:49; `rclone.exe` criado segunda às 08:55 |
| Como persiste? | Autoruns, 4698 | Tarefa `\Microsoft\Windows\SysCache\Refresh` executando `rundll32 svc.dll,Start` a cada logon |
| Timestomping? | MFTECmd (`SI<FN`) | `svc.dll` com data de criação "2021" no SI e sexta-feira no FN |
| O que foi enviado? | SRUM + proxy | `rclone.exe` com 1,9 GB enviados entre 08:56 e 09:14 |

## Fase 4: logs e movimento lateral

A pergunta de escopo: **o atacante saiu de `WS-FIN-07`?**

- **Sysmon 10** em `WS-FIN-07`: `rundll32.exe` acessou o `lsass.exe` no sábado às 02:31, com pilha passando por
  região `UNKNOWN`.
- **4624 tipo 3** nos servidores: a conta `adm.financeiro` (administrador local do servidor do ERP, com sessão
  aberta em `WS-FIN-07` desde sexta) autenticou em `SRV-ERP01` no sábado às 02:40, origem `WS-FIN-07`. Essa conta
  nunca tinha feito logon a partir de estações.
- **7045** em `SRV-ERP01`: serviço com nome aleatório às 02:41, apontando para `C:\Windows\Temp\x.exe`.
- **4104** em `SRV-ERP01`: script de reconhecimento do AD (consultas a grupos administrativos) às 02:44.
- Nenhum outro servidor recebeu logon dessa conta ou da origem.

## Fase 5: rede

- Beaconing de `WS-FIN-07` para `198.51.100.140` a cada 60 s (±10%) desde **sexta 16:50** (aula de
  [táticas](/posts/taticas-mitre-na-pratica/)).
- `SRV-ERP01` com beaconing para o mesmo IP desde sábado 02:42.
- O domínio do instalador e o IP do C2 foram registrados na semana anterior; o IP aparece no ThreatFox como C2 de
  um loader distribuído por anúncios maliciosos.

## A linha do tempo

| Horário (UTC-3) | Host | Evento | Técnica |
|---|---|---|---|
| Sex 16:47 | WS-FIN-07 | Download do instalador falso via anúncio patrocinado | T1189, T1583.008 |
| Sex 16:49 | WS-FIN-07 | Execução; `svc.dll` gravada com timestomping; tarefa agendada criada | T1204.002, T1070.006, T1053.005 |
| Sex 16:50 | WS-FIN-07 | Início do C2 a partir de `svchost.exe` esvaziado | T1055.012, T1071.001 |
| Sáb 02:31 | WS-FIN-07 | Acesso à memória do LSASS | T1003.001 |
| Sáb 02:40 | SRV-ERP01 | Logon com `adm.financeiro` | T1078.003, T1021.002 |
| Sáb 02:41 | SRV-ERP01 | Serviço remoto executando `x.exe`; novo C2 | T1569.002 |
| Sáb 02:44 | SRV-ERP01 | Reconhecimento do AD | T1087.002 |
| Seg 08:55 | WS-FIN-07 | `rclone.exe` baixado | T1105 |
| Seg 08:56–09:14 | WS-FIN-07 | Envio de 1,9 GB de `Documents` para nuvem | T1567.002 |
| Seg 09:12 | — | Alerta do proxy | — |

**Dwell time:** cerca de 64 horas, quase todas no fim de semana.

## Contenção e erradicação

1. Isolar `SRV-ERP01` (coordenado com o dono do ERP), coletar memória e triagem.
2. Desabilitar `adm.financeiro`, trocar a senha e revisar todas as contas com sessão em `WS-FIN-07` desde sexta.
3. Bloquear o domínio, o IP e o serviço de nuvem no proxy e no firewall.
4. Varrer o parque (Velociraptor) por: hash da `svc.dll`, tarefa `SysCache`, serviço com binário em
   `C:\Windows\Temp`, `rclone.exe`. Resultado: nenhum outro host.
5. Reconstruir `WS-FIN-07` e `SRV-ERP01` a partir de imagens limpas.
6. Pedir ao provedor de nuvem a remoção dos dados, via jurídico; avaliar com o DPO o conteúdo exfiltrado (planilhas
   do financeiro com dados de fornecedores e alguns dados pessoais) e a necessidade de comunicação à ANPD.

## O que mudou depois

| Lacuna | Melhoria |
|---|---|
| Usuário podia instalar software baixado da internet | Controle de aplicações nas estações do financeiro; catálogo de software aprovado |
| Conta administrativa com sessão aberta em estação | Contas administrativas só em estações de administração (modelo de camadas); LAPS |
| Nenhum alerta para acesso ao LSASS | Regra de [acesso à memória do LSASS](/deteccao/win-acesso-memoria-lsass/) ativada com ajuste de exceções |
| Nenhum alerta para `rclone` e serviços de nuvem não aprovados | Regra Sigma para `rclone.exe` e categorias de armazenamento em nuvem bloqueadas no proxy |
| Beaconing passou o fim de semana | Caçada semanal de beaconing virou regra agendada (huntbook) |
| Alerta veio só na exfiltração | Regra para `svchost.exe` sem `-k` ou com pai diferente de `services.exe` |

## Teste seu conhecimento

1. Que evidência mostrou que o `svchost.exe` era falso ou esvaziado antes mesmo do `malfind`?
2. Como o caso provou a exfiltração e o volume?
3. Qual lacuna de arquitetura permitiu o movimento lateral para o servidor do ERP?

<details markdown="1">
<summary>Respostas</summary>

1. A árvore de processos: um `svchost.exe` filho de um instalador (o pai legítimo é `services.exe`) e sem o
   argumento `-k`.
2. Pela linha de comando do `rclone` na memória, pelo SRUM (bytes enviados pelo processo) e pelos logs do proxy, que
   confirmaram destino e volume.
3. Uma conta administrativa do servidor com sessão aberta em uma estação comum. Ao roubar as credenciais da memória
   da estação, o atacante obteve acesso ao servidor. Contas de administração devem ser usadas só em estações
   próprias para isso.

</details>

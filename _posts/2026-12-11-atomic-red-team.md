---
title: "Atomic Red Team: executar técnicas do ATT&CK e provar que a detecção funciona"
icone: atom
date: 2026-12-11 08:20:00 -0300
categories: [Purple Team, N1]
tags: [purple team, atomic red team, mitre att&ck, validação de detecção, powershell]
description: "Como usar a biblioteca de testes do Atomic Red Team com o Invoke-AtomicRedTeam: listar, checar pré-requisitos, executar, limpar e registrar o resultado de cada técnica, e como transformar o teste em validação de regra."
image:
  path: /assets/img/posts/atomic-red-team.webp
  alt: "Capa: Atomic Red Team: executar técnicas do ATT&CK e provar que a detecção funciona"
---

O **Atomic Red Team**, mantido pela Red Canary, é uma biblioteca aberta de **testes pequenos e reproduzíveis**,
cada um ligado a uma técnica do MITRE ATT&CK. Cada teste executa a técnica da forma mais simples possível e
informa como desfazer. É a ferramenta ideal para o Purple Team: não exige criar nada ofensivo, só escolher a
técnica e observar o que a defesa vê.

## Como a biblioteca é organizada

Cada técnica tem um arquivo YAML (`atomics/T1053.005/T1053.005.yaml`, por exemplo) com vários testes. Cada teste
descreve:

- plataforma (Windows, Linux, macOS);
- se precisa de privilégio de administrador;
- **pré-requisitos** e como instalá-los;
- **comando** a executar, com parâmetros que você pode alterar;
- **comando de limpeza**.

## Instalação do Invoke-AtomicRedTeam

O módulo PowerShell **Invoke-AtomicRedTeam** executa os testes. Instale **somente no laboratório** (o antivírus
vai, com razão, reclamar de alguns arquivos):

```powershell
IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
Install-AtomicRedTeam -getAtomics
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
```

> Leia o script antes de executar qualquer `IEX` vindo da internet, mesmo de um projeto conhecido. É exatamente o
> hábito que você ensinaria a um usuário.
{: .prompt-warning }

## O fluxo de um teste

Exemplo com **T1053.005, tarefa agendada**, uma técnica de persistência muito usada:

```powershell
# 1. Ver os testes disponíveis para a técnica
Invoke-AtomicTest T1053.005 -ShowDetailsBrief

# 2. Ver os detalhes de um teste (comando, parâmetros, limpeza)
Invoke-AtomicTest T1053.005 -TestNumbers 1 -ShowDetails

# 3. Checar e instalar pré-requisitos
Invoke-AtomicTest T1053.005 -TestNumbers 1 -CheckPrereqs
Invoke-AtomicTest T1053.005 -TestNumbers 1 -GetPrereqs

# 4. Executar (anote o horário!)
Get-Date -Format o
Invoke-AtomicTest T1053.005 -TestNumbers 1

# 5. Limpar
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```

Os números dos testes mudam com o tempo, por isso sempre consulte `-ShowDetailsBrief` antes. Para registrar
automaticamente o que foi executado, use o parâmetro `-LoggingModule` (há módulos que gravam em CSV ou JSON).

## Observando o resultado

Logo após a execução, vá ao SIEM e procure, na janela de horário anotada:

1. **Bloqueado?** O EDR ou o antivírus impediu? (Veja os logs do próprio teste e os alertas.)
2. **Alertado?** Alguma regra disparou? Com que severidade? O alerta tem contexto suficiente para a triagem?
3. **Registrado?** Os eventos brutos existem? Para a tarefa agendada: Security 4698, `Microsoft-Windows-TaskScheduler/Operational` 106, Sysmon 1 com `schtasks.exe`.
4. **Nada?** Falta coleta: auditoria desligada, canal de log não encaminhado, agente parado.

Exemplo de busca rápida no Wazuh/Elastic para a janela do teste:

```text
host.name: "WS01" and (event.code: "4698" or process.name: "schtasks.exe")
```

## Registrando o resultado

Use uma planilha ou, melhor, a camada do **ATT&CK Navigator**: cada técnica testada recebe uma cor de acordo com o
resultado.

| Técnica | Teste | Data | Resultado | Regra | Ação |
|---|---|---|---|---|---|
| T1053.005 | Tarefa agendada via schtasks | 2026-12-11 | Registrado | Nenhuma | Criar regra para tarefas que executam de pastas de usuário |
| T1059.001 | PowerShell codificado | 2026-12-11 | Alertado | `win-powershell-codificado` | Nenhuma |
| T1003.001 | Acesso ao LSASS | 2026-12-11 | Bloqueado | EDR | Conferir se o alerta chega ao SIEM |

## Do teste à regra testada

O ganho real vem de amarrar cada regra a um teste:

1. Na documentação de cada regra (no repositório de detecções), inclua o **teste atômico** que a valida.
2. Ao criar uma regra nova, execute o teste e confirme o disparo antes de publicar.
3. Execute os testes de todas as regras periodicamente (aula de
   [validação contínua](/posts/validacao-continua-de-controles/)) para pegar regras que pararam de funcionar.

> Um teste atômico é **uma** forma de executar a técnica. Uma regra que dispara só com o comando exato do teste
> pode falhar com uma variação mínima usada por um atacante real. Teste também variações: outros parâmetros,
> outro executável, outra forma de chamada.
{: .prompt-info }

## Testes atômicos em Linux

O mesmo módulo funciona no PowerShell para Linux, e os testes de Linux também podem ser executados copiando os
comandos do YAML. Exemplo de técnica fácil de validar: **T1136.001, criar conta local**, que deve aparecer no log
de autenticação e no auditd.

## Teste seu conhecimento

1. Quais são os quatro resultados possíveis de um teste e o que cada um significa?
2. Por que anotar o horário exato antes de executar?
3. Por que não basta a regra disparar com o comando exato do teste atômico?

<details markdown="1">
<summary>Respostas</summary>

1. Bloqueado (um controle impediu), alertado (gerou alerta), registrado (há log mas não alerta) e nada (sem
   rastro, lacuna de visibilidade).
2. Para encontrar rapidamente os eventos correspondentes no SIEM e não confundir com outras atividades.
3. Porque atacantes usam variações. A regra precisa detectar o comportamento, não a string exata de um teste.

</details>

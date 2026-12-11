---
title: "Logs do Windows e do Linux: onde ficam, eventos que importam e como ler"
icone: file-lines
date: 2026-12-11 08:20:00 -0300
categories: [Blue Team, N1]
tags: [blue team, logs, windows, linux, event id]
description: "Os eventos do Windows e os arquivos do Linux que todo analista precisa conhecer, como consultá-los pela linha de comando e como identificar logon, criação de processo e persistência."
image:
  path: /assets/img/posts/logs-windows-e-linux.webp
  alt: "Capa: Logs do Windows e do Linux: onde ficam, eventos que importam e como ler"
---

Log é a memória do sistema. Quase toda investigação começa com a mesma pergunta: **o que os logs dizem que
aconteceu?** Para responder, você precisa saber onde eles ficam, quais eventos importam e se eles estavam
habilitados antes do incidente.

## Windows

Os logs ficam em `C:\Windows\System32\winevt\Logs\*.evtx` e são lidos pelo **Visualizador de Eventos**
(`eventvwr.msc`), pelo PowerShell ou enviados a um SIEM.

| Canal | O que registra |
|---|---|
| **Security** | Logon, uso de privilégios, contas e grupos, auditoria de objetos |
| **System** | Serviços, drivers, desligamentos, limpeza de logs (104) |
| **Application** | Erros de programas, SQL Server, antivírus |
| **Microsoft-Windows-Sysmon/Operational** | Processos, rede, arquivos, registro (se o Sysmon estiver instalado) |
| **Microsoft-Windows-PowerShell/Operational** | Script Block Logging (4104): o código PowerShell executado |
| **Microsoft-Windows-TaskScheduler/Operational** | Tarefas agendadas |
| **Microsoft-Windows-TerminalServices-*** | Sessões RDP |

### Eventos que todo analista deve conhecer

| ID | Evento | Por que importa |
|---|---|---|
| **4624** | Logon com sucesso | Quem entrou, de onde e como (tipo de logon) |
| **4625** | Logon com falha | Força bruta e password spray |
| **4634 / 4647** | Logoff | Duração da sessão |
| **4648** | Logon com credenciais explícitas (`runas`) | Uso de credenciais roubadas |
| **4672** | Privilégios especiais atribuídos | Logon de administrador |
| **4688** | Processo criado | O que foi executado (habilite a linha de comando) |
| **4698** | Tarefa agendada criada | Persistência |
| **4720 / 4726** | Conta criada / excluída | Persistência e limpeza |
| **4728 / 4732 / 4756** | Membro adicionado a grupo | Escalada de privilégio |
| **4740** | Conta bloqueada | Força bruta |
| **4768 / 4769 / 4771** | Kerberos: TGT, ticket de serviço, falha de pré-autenticação | Ataques ao AD |
| **4776** | Validação NTLM | Logons NTLM, pass-the-hash |
| **1102** | Log Security apagado | Encobrimento de rastros |
| **7045** (System) | Serviço instalado | Persistência, PsExec |

### Tipos de logon (campo `LogonType` do 4624)

| Tipo | Significado |
|---|---|
| 2 | Interativo (teclado da máquina) |
| 3 | Rede (compartilhamento, PsExec, WMI) |
| 4 | Batch (tarefa agendada) |
| 5 | Serviço |
| 7 | Desbloqueio de tela |
| 9 | NewCredentials (`runas /netonly`) |
| 10 | Remoto interativo (RDP) |
| 11 | Credenciais em cache (sem acesso ao DC) |

Um logon **tipo 10** de madrugada vindo de outra estação, ou **tipo 3** de uma estação para vários servidores em
sequência, merece atenção.

### Consultando pela linha de comando

```powershell
# 20 últimas falhas de logon
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 20 |
  Select-Object TimeCreated, @{n='Usuario';e={$_.Properties[5].Value}}, @{n='IP';e={$_.Properties[19].Value}}

# processos criados na última hora
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=(Get-Date).AddHours(-1)}
```

```bat
wevtutil qe Security /q:"*[System[(EventID=4624)]]" /c:5 /rd:true /f:text
```

> Por padrão o Windows **não** registra várias coisas importantes: linha de comando no 4688, tarefas
> agendadas (4698), Script Block do PowerShell. Configure a **política de auditoria avançada** e instale o
> **Sysmon** antes de precisar dos logs.
{: .prompt-warning }

## Linux

A maioria dos logs é texto em `/var/log/`, gravado pelo `rsyslog`. Em distribuições com `systemd`, também
existe o **journal**.

| Arquivo | Debian/Ubuntu | RHEL/Rocky/Alma | Conteúdo |
|---|---|---|---|
| Autenticação | `/var/log/auth.log` | `/var/log/secure` | SSH, sudo, su, useradd |
| Geral | `/var/log/syslog` | `/var/log/messages` | Serviços e sistema |
| Kernel | `/var/log/kern.log` | via `dmesg` / journal | Drivers, firewall (iptables/nftables) |
| Auditoria | `/var/log/audit/audit.log` | idem | auditd: syscalls, arquivos vigiados |
| Logins | `/var/log/wtmp`, `btmp`, `lastlog` | idem | Binários: leia com `last`, `lastb`, `lastlog` |
| Web | `/var/log/nginx/`, `/var/log/apache2/` | `/var/log/httpd/` | Acesso e erro |

### Comandos do dia a dia

```bash
sudo tail -f /var/log/auth.log                      # acompanhar em tempo real
sudo grep "Failed password" /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head
                                                    # IPs que mais erraram senha no SSH
sudo grep -E "sudo: .*COMMAND" /var/log/auth.log    # comandos executados com sudo
last -a | head                                      # últimos logins
sudo lastb | head                                   # últimas falhas de login
journalctl -u ssh --since "1 hour ago"              # journal de um serviço
journalctl _UID=0 --since today                     # eventos do root hoje
sudo ausearch -k cron_persist -i                    # eventos do auditd por chave
```

## O que procurar

| Sinal | Windows | Linux |
|---|---|---|
| Força bruta | Muitos 4625, 4740 | Muitos `Failed password`, `lastb` cheio |
| Logon fora do padrão | 4624 tipo 10 de madrugada | `Accepted` de IP desconhecido |
| Privilégio | 4672, 4728/4732 | `sudo` por usuário que não costuma usar |
| Persistência | 4698, 7045, chaves Run | cron, systemd, `authorized_keys` |
| Encobrimento | 1102, 104 | `auth.log` truncado, `history -c` |

Regras prontas para vários desses sinais estão na aba [Detecção](/deteccao/).

## Teste seu conhecimento

1. Qual evento e qual tipo de logon indicam uma sessão RDP bem-sucedida?
2. No Ubuntu, onde ficam as tentativas de login SSH?
3. Por que muitos analistas instalam o Sysmon mesmo com o log Security habilitado?

<details markdown="1">
<summary>Respostas</summary>

1. Evento 4624 com `LogonType` 10.
2. Em `/var/log/auth.log` (e no journal, com `journalctl -u ssh`).
3. O Sysmon registra detalhes que o Security não traz: hash do binário, processo pai, conexões de rede por
   processo, consultas DNS, acesso à memória de outros processos.

</details>

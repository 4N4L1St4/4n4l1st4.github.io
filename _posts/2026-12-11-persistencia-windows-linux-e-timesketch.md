---
title: "Caçando persistência no Windows e no Linux, ADS e linha do tempo com Timesketch"
icone: anchor
date: 2026-12-10 20:40:00 -0300
categories: [Blue Team, N3]
tags: [blue team, forense, persistência, autoruns, ads, timesketch, linux]
description: "Um catálogo dos mecanismos de persistência mais usados no Windows e no Linux, com onde olhar e como coletar em escala (Autoruns, Velociraptor), os fluxos alternativos do NTFS e a análise colaborativa de linha do tempo com Timesketch."
image:
  path: /assets/img/posts/persistencia-windows-linux-e-timesketch.webp
  alt: "Capa: Caçando persistência no Windows e no Linux, ADS e linha do tempo com Timesketch"
---

Erradicar um atacante é, na prática, **encontrar todas as persistências**. Se sobrar uma tarefa agendada ou uma
chave de registro, ele volta depois da "limpeza", e o incidente reabre semanas depois. O N3 precisa conhecer os
mecanismos além dos óbvios e saber varrer o parque inteiro, não só a máquina do alerta.

## Persistência no Windows

| Mecanismo | Onde | ATT&CK | Evidência |
|---|---|---|---|
| Chaves Run e RunOnce | `HKLM` e `HKCU\Software\Microsoft\Windows\CurrentVersion\Run*` | T1547.001 | Sysmon 13 |
| Pasta Inicializar | `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup` e a equivalente de todos os usuários | T1547.001 | Sysmon 11 |
| Tarefas agendadas | `C:\Windows\System32\Tasks`, registro `TaskCache` | T1053.005 | 4698, TaskScheduler 106 |
| Serviços | `HKLM\SYSTEM\CurrentControlSet\Services` | T1543.003 | 7045, 4697 |
| Assinatura de evento WMI | Repositório WMI, namespace `root\subscription` | T1546.003 | Sysmon 19 a 21 |
| Winlogon (`Userinit`, `Shell`) | `HKLM\...\Windows NT\CurrentVersion\Winlogon` | T1547.004 | Sysmon 13 |
| IFEO (depurador de imagem) | `...\Image File Execution Options\<programa>\Debugger` | T1546.012 | Sysmon 13 |
| Recursos de acessibilidade | `sethc.exe`, `utilman.exe` substituídos ou com IFEO | T1546.008 | Hash diferente do original, Sysmon 13 |
| Sequestro de COM | `HKCU\Software\Classes\CLSID\{...}\InprocServer32` | T1546.015 | Sysmon 13 em `HKCU\...\CLSID` |
| Trabalhos BITS | Fila do BITS | T1197 | `Microsoft-Windows-Bits-Client/Operational` |
| Modelos do Office e suplementos | `Normal.dotm`, pasta `XLSTART`, chaves de add-in | T1137 | Sysmon 11 e 13 |
| Contas e chaves de acesso | Usuário local novo, conta de domínio, chave SSH no OpenSSH do Windows | T1136, T1098 | 4720, 4732 |

### Coletando com o Autoruns

O **Autoruns** (Sysinternals) lista praticamente todos esses pontos. A versão de linha de comando gera CSV para
comparar entre máquinas:

```powershell
# todos os tipos de entrada, todos os usuários, com hash e verificação de assinatura, em CSV
.\autorunsc64.exe -accepteula -a * -c -h -s -m -nobanner * > "$env:COMPUTERNAME-autoruns.csv"
```

`-m` esconde as entradas assinadas pela Microsoft, o que reduz muito o volume. Junte os CSVs de várias máquinas e
faça **stacking** (aula de [hunting por comportamento](/posts/hunting-por-comportamento/)): uma entrada que aparece
em uma só máquina, sem assinatura ou com caminho em pasta de usuário, é candidata.

Em escala, o Velociraptor faz o mesmo com o artefato `Windows.Sysinternals.Autoruns` ou com artefatos
específicos (tarefas, serviços, WMI) em todas as máquinas de uma vez.

## Persistência no Linux

| Mecanismo | Onde olhar | ATT&CK |
|---|---|---|
| Cron | `/etc/crontab`, `/etc/cron.*`, `/var/spool/cron/` | T1053.003 |
| Systemd (serviços e timers) | `/etc/systemd/system/`, `~/.config/systemd/user/` | T1543.002, T1053.006 |
| Scripts de shell | `~/.bashrc`, `~/.profile`, `/etc/profile.d/` | T1546.004 |
| Chaves SSH | `~/.ssh/authorized_keys` de todos os usuários, inclusive `root` | T1098.004 |
| Contas | `/etc/passwd` (UID 0 extra), `/etc/sudoers` e `/etc/sudoers.d/` | T1136, T1548.003 |
| Pré-carregamento de bibliotecas | `/etc/ld.so.preload`, variável `LD_PRELOAD` | T1574.006 |
| Módulos de kernel | `/etc/modules`, `/etc/modules-load.d/`, `lsmod` | T1547.006 |
| PAM | Módulos alterados em `/lib/security/` ou `/etc/pam.d/` | T1556.003 |
| Web shells | Diretórios de aplicações web | T1505.003 |

```bash
# arquivos de persistência alterados nos últimos 14 dias
sudo find /etc/cron* /var/spool/cron /etc/systemd /usr/lib/systemd /etc/profile.d \
     /etc/ld.so.preload /etc/sudoers* /root/.ssh /home/*/.ssh /home/*/.bashrc \
     -mtime -14 -type f -ls 2>/dev/null

# timers e serviços habilitados, para comparar com uma máquina limpa
systemctl list-unit-files --state=enabled --no-pager
systemctl list-timers --all --no-pager

# usuários com UID 0 além do root
awk -F: '$3==0 {print $1}' /etc/passwd
```

> Em servidores Linux comprometidos, os comandos do sistema podem ter sido trocados. Prefira coletar com binários
> confiáveis trazidos de fora (ou o Velociraptor) e confira os pacotes com `rpm -Va` ou `debsums -c`.
{: .prompt-warning }

## Fluxos alternativos do NTFS (ADS)

O NTFS permite que um arquivo tenha **fluxos de dados alternativos**, além do conteúdo principal. O Windows usa
isso legitimamente (o fluxo `Zone.Identifier` marca arquivos baixados da internet), e atacantes usam para esconder
conteúdo (T1564.004), porque o Explorer não mostra o fluxo nem o tamanho dele.

```powershell
# listar fluxos de arquivos em uma pasta
Get-Item C:\Users\Public\* -Stream * | Where-Object Stream -ne ':$DATA' |
  Select-Object FileName, Stream, Length

# ler um fluxo
Get-Content C:\Users\Public\relatorio.txt -Stream oculto

# de onde veio um download (URL e zona)
Get-Content C:\Users\maria\Downloads\fatura.zip -Stream Zone.Identifier
```

O `Zone.Identifier` é também **evidência útil**: guarda a zona de origem e, muitas vezes, a URL de onde o arquivo
foi baixado (`HostUrl`). O Sysmon 15 registra a criação desses fluxos.

## Linha do tempo colaborativa com Timesketch

Em incidentes grandes, várias pessoas analisam linhas do tempo de muitas máquinas ao mesmo tempo. O **Timesketch**
(open source, do mesmo ecossistema do Plaso) resolve isso:

- importa arquivos `.plaso`, CSV e JSONL (inclusive as saídas das ferramentas de Eric Zimmerman e do Volatility);
- permite buscar em todas as linhas do tempo juntas, marcar eventos com estrela e etiquetas, e comentar;
- tem *analyzers* que marcam automaticamente eventos interessantes (logins, navegação, execução);
- a **história** (*story*) do caso é escrita dentro da ferramenta, ligada aos eventos que a sustentam.

Fluxo típico em um caso com dez máquinas:

1. Coletar com KAPE ou Velociraptor (aula de [coleta de evidências](/posts/coleta-de-evidencias-kape-velociraptor/)).
2. Processar cada máquina com o Plaso e importar no Timesketch, um *timeline* por máquina.
3. Buscar os indicadores conhecidos em todas de uma vez (hash, IP, nome de conta, nome de tarefa).
4. Marcar os eventos confirmados e escrever a história do ataque.
5. Exportar os eventos marcados como a linha do tempo oficial do relatório.

## Fechando a erradicação

Antes de declarar o atacante fora, verifique em **todas** as máquinas do escopo:

- todas as persistências conhecidas do caso foram removidas;
- a varredura de Autoruns (ou equivalente) não mostra outras entradas suspeitas;
- contas criadas ou alteradas pelo atacante foram removidas e as senhas privilegiadas, trocadas;
- não há chaves SSH, tokens ou aplicativos OAuth autorizados pelo atacante;
- o monitoramento reforçado está ativo para pegar uma tentativa de retorno.

## Teste seu conhecimento

1. Por que o stacking de entradas do Autoruns funciona bem para achar persistência?
2. Cite três locais de persistência no Linux que devem ser conferidos em todo incidente.
3. Para que o fluxo `Zone.Identifier` pode ser útil na investigação?

<details markdown="1">
<summary>Respostas</summary>

1. Porque máquinas do mesmo perfil têm quase as mesmas entradas de inicialização. Uma entrada única, sem
   assinatura ou em pasta de usuário, se destaca no meio das comuns.
2. Por exemplo: cron, serviços e timers do systemd, `authorized_keys` de todos os usuários, `/etc/ld.so.preload`,
   `sudoers` e usuários com UID 0.
3. Ele indica que o arquivo veio da internet e muitas vezes guarda a URL de origem, o que ajuda a descobrir o
   vetor de entrada e novos indicadores.

</details>

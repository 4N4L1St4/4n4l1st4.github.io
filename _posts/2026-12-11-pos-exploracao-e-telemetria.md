---
title: "Pós-acesso e telemetria: descoberta, credenciais e movimento lateral pelo que deixam nos logs"
icone: route
date: 2026-12-11 08:50:00 -0300
categories: [Purple Team, N1]
tags: [purple team, pós-exploração, movimento lateral, credenciais, descoberta, telemetria, mitre att&ck]
description: "As técnicas que um atacante usa depois de entrar (descoberta, acesso a credenciais, movimento lateral e persistência) organizadas pela telemetria que geram, com testes seguros para o laboratório e as regras do blog que cada uma valida."
image:
  path: /assets/img/posts/pos-exploracao-e-telemetria.webp
  alt: "Capa: Pós-acesso e telemetria: descoberta, credenciais e movimento lateral pelo que deixam nos logs"
---

Depois do acesso inicial, todo atacante passa pelas mesmas fases: **descobrir** o ambiente, **obter credenciais**,
**mover-se** para sistemas mais valiosos e **persistir**. Essa é a parte do ataque com mais oportunidades de
detecção, porque o atacante precisa interagir com o ambiente. O Purple Team executa essas técnicas no
laboratório, com testes conhecidos, para confirmar que cada uma deixa o rastro esperado.

## Mapa técnica → telemetria

### Descoberta (TA0007)

| Técnica | Exemplo de execução | Telemetria esperada |
|---|---|---|
| T1033 Descoberta do usuário | `whoami /all` | Sysmon 1 / Security 4688 com linha de comando |
| T1087.002 Contas do domínio | `net group "Domain Admins" /domain` | 4688 de `net.exe`; no DC, consultas LDAP (se auditadas) |
| T1482 Relações de confiança | `nltest /domain_trusts` | 4688 de `nltest.exe` |
| T1018 Hosts remotos | Varredura interna, consultas LDAP em massa | Conexões para muitos destinos (Sysmon 3, firewall), consultas LDAP |
| T1135 Compartilhamentos | `net view \\SRV01` | 5140/5145 nos servidores (auditoria de compartilhamento) |

Isoladamente, cada uma é comum em administração. Em sequência, no mesmo host e em poucos minutos, contam uma
história: é o caso clássico de **alerta baseado em risco** (aula de
[arquitetura de detecção](/posts/arquitetura-de-deteccao-edr-siem-soar/)).

### Acesso a credenciais (TA0006)

| Técnica | Telemetria esperada | Regra no blog |
|---|---|---|
| T1003.001 Memória do LSASS | Sysmon 10 com acesso ao `lsass.exe` | [Acesso à memória do LSASS](/deteccao/win-acesso-memoria-lsass/) |
| T1558.003 Kerberoasting | 4769 com cifra RC4 para contas de serviço | [Kerberoasting](/deteccao/ad-kerberoasting/) |
| T1003.006 DCSync | 4662 com direitos de replicação por conta que não é DC | [DCSync](/deteccao/ad-dcsync/) |
| T1110.003 Password spray | Muitas falhas 4625/4771, uma senha para muitos usuários | [Password spray](/deteccao/win-password-spray/) |

### Movimento lateral (TA0008)

| Técnica | Telemetria na origem | Telemetria no destino |
|---|---|---|
| T1021.002 SMB / compartilhamentos administrativos | Conexão para porta 445 | 4624 tipo 3, 5140 (`ADMIN$`, `C$`), serviço criado 7045 |
| T1021.001 RDP | Processo `mstsc.exe`, conexão 3389 | 4624 tipo 10, logs do `TerminalServices` |
| T1021.006 WinRM | Conexão 5985/5986 | `wsmprovhost.exe` como processo pai |
| T1047 WMI remoto | Conexão RPC | `WmiPrvSE.exe` gerando processos |

A combinação mais confiável é **logon de rede (tipo 3) seguido de criação de serviço ou de processo remoto** no
mesmo host em poucos segundos.

### Persistência (TA0003)

| Técnica | Telemetria | Regra no blog |
|---|---|---|
| T1053.005 Tarefa agendada | 4698, Sysmon 1 com `schtasks.exe` | [Tarefa agendada criada](/deteccao/win-tarefa-agendada-criada/) |
| T1543.003 Serviço novo | 7045, 4697 | [Serviço instalado](/deteccao/win-servico-instalado/) |
| T1547.001 Chave Run | Sysmon 13 em `...\CurrentVersion\Run` | |
| T1098 Inclusão em grupo privilegiado | 4728/4732/4756 | [Grupo privilegiado](/deteccao/ad-grupo-privilegiado/) |

## Executando no laboratório

Use testes do [Atomic Red Team](/posts/atomic-red-team/) sempre que existirem, porque já trazem a limpeza. Uma
sequência curta que simula a fase de descoberta:

```powershell
Get-Date -Format o
Invoke-AtomicTest T1033  -ShowDetailsBrief      # escolha um teste e execute com -TestNumbers
Invoke-AtomicTest T1087.002 -ShowDetailsBrief
Invoke-AtomicTest T1482  -ShowDetailsBrief
```

Para movimento lateral, prefira ações administrativas legítimas entre duas máquinas do laboratório (um `sc.exe
\\WS02 create` seguido de remoção, uma sessão `Enter-PSSession`), sempre observando os dois lados.

> Testes de acesso a credenciais (LSASS, DCSync) expõem segredos reais. Só no laboratório, com contas de teste e
> snapshots para restaurar. Em produção, valide essas regras com eventos de teste no SIEM (como o
> `wazuh-logtest`), nunca executando o ataque.
{: .prompt-danger }

## Registrando a cobertura

Para cada técnica, anote o resultado (bloqueado, alertado, registrado, nada) e as fontes de log usadas. As lacunas
mais comuns em ambientes reais:

- auditoria de **compartilhamento** (5140/5145) desligada nos servidores;
- **linha de comando** ausente no 4688 (GPO não configurada);
- logs de **WinRM e WMI** não coletados;
- eventos do **DC** coletados, mas sem as subcategorias de Kerberos e serviço de diretório.

Cada lacuna vira uma ação concreta para a equipe de infraestrutura e um novo teste no próximo ciclo.

## Teste seu conhecimento

1. Por que as técnicas de descoberta são difíceis de detectar isoladamente, e qual a solução?
2. Que combinação de eventos no destino é forte indício de movimento lateral por SMB?
3. Como validar em produção uma regra de DCSync sem executar o ataque?

<details markdown="1">
<summary>Respostas</summary>

1. Porque cada comando também é usado por administradores. A solução é correlacionar: vários comandos de descoberta
   no mesmo host em pouco tempo, ou alertas baseados em risco.
2. Logon de rede (4624 tipo 3) seguido de acesso a compartilhamento administrativo (5140) e criação de serviço
   (7045) em poucos segundos.
3. Injetando um evento de teste equivalente no SIEM (por exemplo, com o `wazuh-logtest` ou a fila de eventos) e
   conferindo o alerta, sem executar a replicação real.

</details>

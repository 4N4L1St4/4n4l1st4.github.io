---
title: "Alertas comuns no SOC e como fazer a triagem"
icone: bell
date: 2026-12-11 10:40:00 -0300
categories: [Blue Team, N1]
tags: [blue team, soc, triagem, alertas, falso positivo]
description: "Os alertas que mais aparecem na fila de um SOC, a lógica de cada um, as perguntas de triagem, os falsos positivos típicos e como simular cada alerta em laboratório."
image:
  path: /assets/img/posts/alertas-comuns-no-soc.webp
  alt: "Capa: Alertas comuns no SOC e como fazer a triagem"
---

Todo dia o analista N1 enfrenta a mesma fila: dezenas ou centenas de alertas, a maioria benigna. A habilidade
central é **decidir rápido e com evidência** se cada um é verdadeiro positivo, falso positivo ou precisa escalar.

## Método de triagem em cinco perguntas

1. **O que disparou?** Leia a regra: qual a lógica e qual o limiar?
2. **Quem e onde?** Usuário (é admin? é conta de serviço?) e ativo (estação, servidor crítico?).
3. **É normal para essa entidade?** Busque os últimos 30 dias do mesmo usuário/host/IP.
4. **O que aconteceu antes e depois?** Cinco a dez minutos ao redor do alerta.
5. **Qual a conclusão?** Registre com evidência: *"FP: tarefa de backup do servidor X, mesma origem há 90 dias"*.

## Os alertas mais comuns

### Falhas de login em massa

- **Lógica:** muitas falhas (4625, `Failed password`) do mesmo IP ou para a mesma conta.
- **Triagem:** origem interna ou externa? Uma conta (força bruta) ou muitas (spray)? Houve **sucesso** depois?
- **FP típico:** senha antiga salva num celular ou num serviço, gerando falhas a cada poucos minutos.
- **Regras:** [password spray](/deteccao/win-password-spray/), [SSH sucesso após falhas](/deteccao/linux-ssh-sucesso-apos-falhas/).

```text
index=wineventlog EventCode=4625
| stats count dc(TargetUserName) as contas by IpAddress
| where count > 10
```

### PowerShell suspeito

- **Lógica:** `-enc`, `-w hidden`, `IEX`, `DownloadString`, `FromBase64String` na linha de comando.
- **Triagem:** quem é o processo pai? Decodifique o Base64 (é UTF-16LE) e leia o que faz.
- **FP típico:** ferramentas de gerenciamento (SCCM, Intune, scripts de TI) que usam `-enc` legitimamente.

```bash
echo 'SQBFAFgAKAAuAC4ALgApAA==' | base64 -d | iconv -f UTF-16LE -t UTF-8; echo
```

### Conta criada ou adicionada a grupo privilegiado

- **Lógica:** 4720 (conta criada), 4728/4732/4756 (membro adicionado a grupo), principalmente fora do horário.
- **Triagem:** quem criou? Existe chamado ou mudança aprovada? O nome segue o padrão da empresa?
- **FP típico:** integração automática do RH ou do provisionamento.
- **Regra:** [conta adicionada a grupo privilegiado](/deteccao/ad-grupo-privilegiado/).

```text
index=wineventlog EventCode=4720
| eval hora=tonumber(strftime(_time,"%H"))
| where hora < 6 OR hora >= 22
| table _time SubjectUserName TargetUserName host
```

### RDP de origem incomum

- **Lógica:** 4624 com `LogonType=10` vindo de fora do país, de fora da VPN ou de uma estação para um servidor crítico.
- **Triagem:** o usuário costuma acessar esse servidor? A origem é um jump server?

```text
index=wineventlog EventCode=4624 LogonType=10
| iplocation IpAddress
| search Country!="Brazil"
```

### LOLBins (binários legítimos usados para o mal)

- **Lógica:** `certutil -urlcache`, `mshta http…`, `regsvr32 /i:http…`, `rundll32` carregando DLL de `AppData`, `bitsadmin /transfer`.
- **Triagem:** a linha de comando tem URL ou caminho de usuário? Quem é o pai?
- **FP típico:** `certutil` usado por TI para conferir hash (`-hashfile`), que é inofensivo.

### Malware detectado pelo antivírus/EDR

- **Lógica:** detecção com ação **bloqueada** ou **não bloqueada**.
- **Triagem:** se foi bloqueado, de onde veio o arquivo (e-mail, download, pendrive)? Se **não** foi bloqueado,
  trate como incidente: isole e investigue. Veja o post sobre [EDR](/posts/edr/).

### Viagem impossível e login de país novo

- **Lógica:** logins do mesmo usuário em lugares distantes num intervalo curto.
- **Triagem:** é VPN corporativa, proxy de nuvem ou celular com roaming? Houve MFA? Houve mudança de regras de
  caixa de correio ou consentimento de app logo depois?

## Simulando no laboratório

Gerar o alerta você mesmo é a melhor forma de aprender a triá-lo:

| Alerta | Como gerar (só em laboratório) |
|---|---|
| Falhas de login | `runas /user:LAB\teste cmd` com senha errada várias vezes |
| PowerShell codificado | `powershell -enc VwByAGkAdABlAC0ASABvAHMAdAAgAHQAZQBzAHQAZQA=` (só escreve "teste") |
| Conta criada | `net user lab_teste Senha!Longa2026 /add` e depois `net user lab_teste /delete` |
| LOLBin | `certutil -urlcache -f http://IP_DO_LAB/teste.txt teste.txt` |

Depois de cada um: encontre o evento, aplique as cinco perguntas e escreva a conclusão como faria num caso real.
Cada regra da aba [Detecção](/deteccao/) traz um roteiro de teste completo.

## Teste seu conhecimento

1. Qual a primeira coisa a verificar num alerta de força bruta para saber se virou incidente?
2. Como ler o conteúdo de um `powershell -enc`?
3. Por que registrar o motivo de um falso positivo?

<details markdown="1">
<summary>Respostas</summary>

1. Se houve login com **sucesso** da mesma origem depois das falhas.
2. Decodificando o Base64 e convertendo de UTF-16LE para texto.
3. Para ajustar a regra (exceção bem definida) e para que o próximo analista não repita a investigação.

</details>

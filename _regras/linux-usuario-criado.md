---
title: "Novo usuário local criado (e alerta crítico para UID 0)"
plataforma: Linux
fonte: "auth.log / secure (useradd)"
tatica: Persistência
mitre: [T1136.001]
severidade: Média
teste: Produção
resumo: "Criação de conta local, e uma variação crítica quando a conta nova tem UID 0, ou seja, é um segundo root."
---

## O que detecta

- Criação de **qualquer usuário local** com `useradd` ou `adduser`.
- Variação **crítica**: usuário criado com **UID 0**, que tem os mesmos poderes do `root` com outro nome.

## Por que importa

Criar uma conta é a forma mais simples de **garantir acesso** depois de uma invasão. Uma conta com UID 0 é um
"root escondido": passa despercebida numa olhada rápida no `/etc/passwd` e não aparece em listas de quem tem `sudo`.

## Log necessário

O log padrão de autenticação (`/var/log/auth.log` ou `/var/log/secure`). O `useradd` grava uma linha assim:

```text
useradd[2210]: new user: name=suporte, UID=1003, GID=1003, home=/home/suporte, shell=/bin/bash, from=/dev/pts/0
```

Para pegar também quem edita o `/etc/passwd` direto (sem usar `useradd`), adicione um watch no auditd:

```text
-w /etc/passwd -p wa -k identidade
-w /etc/shadow -p wa -k identidade
```

## Regra Sigma

```yaml
title: Novo usuário local criado no Linux
id: 0e3dc4d7-27f0-4e27-a775-22eb9af98b07
status: experimental
description: Detecta criação de usuário local pelo useradd
author: 4n4l1st4
date: 2026-12-10
tags:
  - attack.persistence
  - attack.t1136.001
logsource:
  product: linux
detection:
  keywords:
    - 'new user: name='
  condition: keywords
falsepositives:
  - Criação de contas pelo time de infraestrutura
  - Pacotes que criam usuário de serviço na instalação
level: medium
```

## Regra Wazuh

```xml
<group name="local,linux,adduser,">
  <rule id="100340" level="8">
    <if_sid>5902</if_sid>
    <description>Novo usuário local criado: $(dstuser)</description>
    <mitre>
      <id>T1136.001</id>
    </mitre>
  </rule>

  <rule id="100341" level="15">
    <if_sid>100340</if_sid>
    <regex type="pcre2">UID=0,</regex>
    <description>Usuário criado com UID 0 (segundo root): $(dstuser)</description>
    <mitre>
      <id>T1136.001</id>
      <id>T1078</id>
    </mitre>
  </rule>
</group>
```

A regra nativa **5902** do Wazuh já identifica o `new user`. A 100340 dá nome e nível, e a 100341 sobe para
crítico quando aparece `UID=0`.

## Como testar

**Usuário comum: seguro em produção.**

```bash
sudo useradd -M -s /usr/sbin/nologin teste_deteccao
sudo userdel teste_deteccao
```

**Resultado esperado:** um alerta de nível 8 com `teste_deteccao`.

**Usuário com UID 0: somente em laboratório.** Durante o teste existe de fato uma segunda conta root, e remover
uma conta com UID 0 exige cuidado:

```bash
sudo useradd -o -u 0 -M -s /usr/sbin/nologin teste_uid0
# o userdel recusa remover porque há processos rodando com UID 0; remova a linha manualmente:
sudo sed -i '/^teste_uid0:/d' /etc/passwd /etc/shadow /etc/group /etc/gshadow
```

**Resultado esperado:** um alerta de nível 15.

## Falsos positivos

Criação de contas pela equipe de infraestrutura e pacotes que criam **usuários de serviço** (`postgres`, `nginx`).
Esses últimos costumam ter shell `/usr/sbin/nologin` e UID abaixo de 1000, o que ajuda a filtrar. **UID 0 não tem
falso positivo aceitável.**

## Resposta

1. Existe chamado para a criação? Quem rodou o comando? Veja o `sudo` no mesmo log, logo antes.
2. Para UID 0: `awk -F: '$3 == 0' /etc/passwd` lista todas as contas root. Só deveria existir `root`.
3. Conta não autorizada: bloqueie (`usermod -L`), verifique `~/.ssh/authorized_keys` dela, e trate o servidor como comprometido.

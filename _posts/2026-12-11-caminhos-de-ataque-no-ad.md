---
title: "Caminhos de ataque no Active Directory: BloodHound, PingCastle e a correção pelo lado da defesa"
icone: sitemap
date: 2026-12-11 09:50:00 -0300
categories: [Purple Team, N2]
tags: [purple team, active directory, bloodhound, pingcastle, caminhos de ataque, tiering, hardening]
description: "Como usar BloodHound e PingCastle para enxergar os caminhos que levam de um usuário comum a administrador do domínio, priorizar os pontos de estrangulamento, corrigir as más configurações mais comuns e detectar a coleta."
image:
  path: /assets/img/posts/caminhos-de-ataque-no-ad.webp
  alt: "Capa: Caminhos de ataque no Active Directory: BloodHound, PingCastle e a correção pelo lado da defesa"
---

No Active Directory, a pergunta mais importante não é "quais contas são administradoras?", e sim **"quem consegue
chegar a ser administrador, e por qual caminho?"**. Sessões abertas, permissões herdadas, grupos aninhados e
delegações formam um grafo em que um usuário comum pode estar a três passos do domínio. O Purple Team usa as mesmas
ferramentas dos atacantes para **ver e cortar** esses caminhos antes deles.

## As ferramentas

| Ferramenta | O que faz | Uso no Purple Team |
|---|---|---|
| **BloodHound** (Community Edition) | Coleta objetos, permissões e sessões do AD (coletor SharpHound) e monta um grafo com caminhos de ataque | Encontrar caminhos até os grupos privilegiados e os pontos que mais cortam caminhos |
| **PingCastle** | Auditoria do AD com nota de risco e lista de más configurações | Visão rápida de higiene e acompanhamento ao longo do tempo |
| **Purple Knight** | Avaliação gratuita de indicadores de exposição do AD e do Entra ID | Complemento ao PingCastle |

> A coleta do BloodHound gera muitas consultas LDAP e, dependendo do método, conexões a todas as estações. Faça com
> autorização, em janela combinada e com o SOC ciente. Os dados coletados são um mapa do ataque: guarde como
> informação **confidencial**.
{: .prompt-warning }

## Lendo o grafo

Cada aresta do BloodHound é uma relação que um atacante pode abusar:

| Aresta | Significa | Correção típica |
|---|---|---|
| `MemberOf` | Membro (inclusive aninhado) de um grupo | Revisar grupos aninhados em grupos privilegiados |
| `HasSession` | Usuário privilegiado tem sessão aberta na máquina | Modelo de camadas: administradores não fazem logon em estações |
| `AdminTo` | Administrador local da máquina | Remover grupos amplos dos administradores locais; LAPS |
| `GenericAll`, `GenericWrite`, `WriteDacl`, `WriteOwner` | Controle sobre o objeto (pode trocar senha, alterar membros, mudar permissões) | Remover ACLs excessivas, especialmente de grupos amplos |
| `ForceChangePassword` | Pode redefinir a senha do alvo | Restringir a quem realmente faz suporte, e só para contas não privilegiadas |
| `AllowedToDelegate`, `AllowedToAct` | Delegação Kerberos | Revisar delegações; nunca delegação irrestrita fora dos DCs |
| `DCSync` (`GetChanges` + `GetChangesAll`) | Pode replicar senhas do domínio | Só controladores de domínio |
| `ADCSESC1` a `ESC...` | Modelos de certificado vulneráveis | Corrigir modelos (aula abaixo) |

A consulta mais útil para a defesa é **"caminhos mais curtos até Domain Admins a partir de Domain Users"**: se
existir algum, qualquer usuário comprometido por phishing chega ao domínio.

## Priorizar pelos pontos de estrangulamento

Não tente corrigir todas as arestas. Procure os **pontos de estrangulamento**: objetos por onde passam muitos
caminhos. Exemplos comuns:

- o grupo de suporte com `GenericAll` em uma OU que contém contas de serviço privilegiadas;
- um servidor onde administradores do domínio deixam sessões e que muitos usuários administram;
- uma conta de serviço com SPN, senha fraca (alvo de Kerberoasting) e membro de grupo privilegiado.

Cortar um ponto de estrangulamento elimina dezenas de caminhos de uma vez. Depois de corrigir, **colete de novo** e
compare: o número de caminhos e de usuários com caminho até o domínio deve cair.

## Más configurações mais comuns

| Achado | Risco | Correção |
|---|---|---|
| Contas de serviço com SPN em grupos privilegiados | Kerberoasting leva direto ao domínio | gMSA, senhas longas, remover do grupo, cifra AES |
| Contas sem pré-autenticação Kerberos | AS-REP roasting | Ativar a pré-autenticação |
| Delegação irrestrita em servidores | Roubo de tíquetes de quem se conecta | Remover ou trocar por delegação restrita |
| Modelos de certificado (AD CS) que deixam o solicitante escolher o nome | Emitir certificado como administrador | Corrigir o modelo, exigir aprovação, auditar com ferramentas como Locksmith |
| Senha de administrador local igual em todas as máquinas | Movimento lateral imediato | **LAPS** |
| Muitos membros em Domain Admins e grupos equivalentes | Superfície enorme | Grupos quase vazios, contas administrativas separadas |
| Usuários com senha que nunca expira e antiga | Senhas vazadas continuam válidas | Política de senhas e revisão |

## Detectando a coleta

Atacantes também rodam o BloodHound. Sinais úteis:

- **volume anormal de consultas LDAP** de uma estação (é preciso auditar as consultas no DC ou ter um sensor de
  identidade, como o Microsoft Defender for Identity);
- uma estação abrindo sessões SMB para **todas** as outras em pouco tempo (enumeração de sessões);
- consultas a objetos ou atributos **isca** (*honeytokens*): uma conta falsa atraente, com SPN, monitorada pelo
  evento 4769 ou por leituras do objeto.

Executar a coleta autorizada do Purple Team é o teste dessas regras.

## Teste seu conhecimento

1. Por que a pergunta "quem pode chegar a administrador?" é mais importante que "quem é administrador?"?
2. O que é um ponto de estrangulamento e por que priorizá-lo?
3. Como uma conta isca ajuda a detectar a coleta ou o Kerberoasting?

<details markdown="1">
<summary>Respostas</summary>

1. Porque permissões, sessões, grupos aninhados e delegações criam caminhos indiretos. Um usuário que não é
   administrador pode chegar ao domínio em poucos passos.
2. É um objeto por onde passam muitos caminhos de ataque. Corrigi-lo elimina muitos caminhos de uma vez, com pouco
   esforço.
3. Ninguém tem motivo legítimo para consultar ou pedir tíquete para a conta isca. Qualquer acesso a ela (por exemplo,
   um 4769 para o seu SPN) é um sinal de alta fidelidade.

</details>

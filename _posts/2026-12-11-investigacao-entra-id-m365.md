---
title: "Investigação em nuvem: Entra ID e Microsoft 365 na prática"
icone: cloud
date: 2026-12-10 19:10:00 -0300
categories: [Blue Team, N2]
tags: [blue team, nuvem, entra id, microsoft 365, kql, sentinel, bec]
description: "As fontes de log do Entra ID e do Microsoft 365, os ataques mais comuns (força bruta, fadiga de MFA, roubo de sessão, regras de caixa de correio, consentimento OAuth) e as consultas KQL para encontrar cada um."
image:
  path: /assets/img/posts/investigacao-entra-id-m365.webp
  alt: "Capa: Investigação em nuvem: Entra ID e Microsoft 365 na prática"
---

Em muitas empresas o ataque mais comum já não começa com malware na estação: começa com **uma identidade**. Uma
senha vazada, um MFA aprovado por engano ou um cookie de sessão roubado dão acesso ao e-mail, aos arquivos e, às
vezes, à administração da nuvem, sem tocar em nenhum endpoint. Para investigar isso, o analista N2 precisa
conhecer os logs de identidade e de aplicações da nuvem. Esta aula usa o **Microsoft Entra ID** (antigo Azure AD)
e o **Microsoft 365**, por serem os mais comuns no Brasil. A lógica vale para Google Workspace e Okta.

## Fontes de log

| Fonte | O que registra | Tabela no Sentinel | Retenção padrão no portal |
|---|---|---|---|
| **Sign-in logs** do Entra ID | Cada login: usuário, IP, país, aplicativo, resultado, MFA, dispositivo | `SigninLogs`, `AADNonInteractiveUserSignInLogs` | 7 dias (Free) ou 30 dias (P1/P2) |
| **Audit logs** do Entra ID | Mudanças: usuários, grupos, funções, aplicativos, consentimentos | `AuditLogs` | 7 ou 30 dias |
| **Unified Audit Log** (Purview) | Atividade no Exchange, SharePoint, OneDrive, Teams | `OfficeActivity` | Depende da licença |
| **Activity log** do Azure | Operações em recursos (VMs, chaves, storage) | `AzureActivity` | 90 dias |
| **Defender XDR** | E-mails, endpoints, identidades, aplicativos de nuvem | `EmailEvents`, `CloudAppEvents`, `IdentityLogonEvents` | Conforme a licença |

> A retenção padrão é curta. Se os logs não forem enviados a um SIEM ou exportados, uma investigação iniciada
> duas semanas depois do ataque pode não ter dados. Configure a exportação **antes** de precisar.
{: .prompt-warning }

Sem Sentinel, os mesmos dados podem ser exportados pelo portal, pelo Microsoft Graph ou por ferramentas de
resposta como o **Microsoft-Extractor-Suite** (Invictus IR), que coleta sign-ins, auditoria e o Unified Audit Log
para análise offline.

## Ataque 1: força bruta e *password spraying*

Muitas senhas contra uma conta (força bruta) ou uma senha comum contra muitas contas (*spraying*). O código de
erro `50126` significa usuário ou senha inválidos.

```text
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == "50126"
| summarize Falhas = count(), Contas = dcount(UserPrincipalName), Exemplos = make_set(UserPrincipalName, 5)
    by IPAddress, bin(TimeGenerated, 1h)
| where Contas >= 10
| order by Contas desc
```

Muitas **contas** por IP indicam spraying. Depois, verifique se algum desses IPs teve **sucesso**
(`ResultType == "0"`).

## Ataque 2: fadiga de MFA

O atacante já tem a senha e dispara várias notificações de MFA até o usuário aprovar por cansaço ou engano. O
padrão é uma sequência de MFA negado ou não respondido seguida de um sucesso.

```text
let negados = SigninLogs
  | where TimeGenerated > ago(1d) and ResultType in ("500121", "50074")
  | summarize Negados = count(), Primeiro = min(TimeGenerated) by UserPrincipalName, IPAddress;
SigninLogs
| where TimeGenerated > ago(1d) and ResultType == "0"
| join kind=inner negados on UserPrincipalName, IPAddress
| where Negados >= 3 and TimeGenerated > Primeiro
| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, Negados
```

A defesa é exigir **correspondência de número** ou métodos resistentes a phishing (FIDO2, Windows Hello).

## Ataque 3: roubo de sessão (AiTM)

Kits de phishing do tipo *adversary-in-the-middle* ficam entre o usuário e a página real da Microsoft: o usuário
digita a senha e aprova o MFA, e o atacante captura o **cookie de sessão**, que dispensa MFA depois. Sinais:

- login bem-sucedido com MFA seguido, minutos depois, de uso da mesma sessão a partir de outro IP, país ou
  provedor de hospedagem;
- alertas do Entra ID Protection como *Anomalous token* ou *Unfamiliar sign-in properties*;
- logo em seguida, criação de regra de caixa de correio (ataque 4).

```text
SigninLogs
| where TimeGenerated > ago(7d) and ResultType == "0"
| summarize IPs = make_set(IPAddress, 10), Paises = make_set(Location, 10), QtdPaises = dcount(Location)
    by UserPrincipalName, SessionId
| where QtdPaises > 1
```

> Contenção para roubo de sessão: **revogar as sessões** do usuário (no portal ou com
> `Revoke-MgUserSignInSession`), além de trocar a senha. Só trocar a senha não invalida um cookie já roubado em
> todos os cenários.
{: .prompt-danger }

## Ataque 4: regras de caixa de correio (BEC)

Em fraudes por e-mail corporativo (*Business Email Compromise*), o atacante cria regras para esconder respostas
ou desviar mensagens: mover e-mails com "fatura" ou "pagamento" para a pasta RSS, apagar respostas, encaminhar
para fora.

```text
OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")
| extend Parametros = tostring(Parameters)
| where Parametros has_any ("ForwardTo", "RedirectTo", "DeleteMessage", "MoveToFolder", "RSS")
| project TimeGenerated, UserId, ClientIP, Operation, Parametros
```

Encaminhamentos externos configurados na caixa (`Set-Mailbox -ForwardingSmtpAddress`) também devem ser
monitorados.

## Ataque 5: consentimento a aplicativo malicioso

O usuário recebe um link para "autorizar um aplicativo" que pede permissões como ler e-mail (`Mail.Read`) ou
acesso offline (`offline_access`). Se ele consente, o atacante acessa a caixa por API, sem senha e sem MFA, até o
consentimento ser revogado.

```text
AuditLogs
| where TimeGenerated > ago(30d) and OperationName == "Consent to application"
| extend Usuario = tostring(InitiatedBy.user.userPrincipalName),
         App = tostring(TargetResources[0].displayName)
| project TimeGenerated, Usuario, App, TargetResources
```

A prevenção é restringir o consentimento de usuários a aplicativos de editores verificados ou exigir aprovação
do administrador.

## Outros sinais que valem regra

| Sinal | Onde |
|---|---|
| Autenticação legada (IMAP, POP, SMTP básico), que ignora MFA | `SigninLogs`, campo `ClientAppUsed` |
| Login por *device code* sem motivo (phishing de código de dispositivo) | `SigninLogs`, `AuthenticationProtocol == "deviceCode"` |
| Usuário adicionado a função administrativa | `AuditLogs`, `Add member to role` |
| Novo método de MFA registrado logo após login suspeito | `AuditLogs`, *User registered security info* |
| Download em massa do SharePoint ou OneDrive | `OfficeActivity`, `FileDownloaded` por usuário e hora |

## Roteiro de resposta para conta comprometida

1. Desabilitar a conta ou bloquear o login; **revogar sessões**; trocar a senha.
2. Revisar e remover métodos de MFA adicionados pelo atacante.
3. Remover regras de caixa e encaminhamentos maliciosos.
4. Revogar consentimentos de aplicativos suspeitos.
5. Levantar o que foi acessado (e-mails lidos, arquivos baixados) no Unified Audit Log.
6. Procurar o mesmo IP e o mesmo padrão em outras contas.
7. Avaliar a necessidade de comunicação (LGPD) conforme os dados acessados.

## Teste seu conhecimento

1. Qual a diferença, nos logs, entre força bruta e *password spraying*?
2. Por que trocar a senha não basta em um ataque AiTM?
3. Que regra de caixa de correio é típica de BEC e por quê?

<details markdown="1">
<summary>Respostas</summary>

1. Força bruta são muitas falhas contra **uma** conta; spraying são poucas tentativas contra **muitas** contas
   a partir da mesma origem. A contagem distinta de contas por IP (`dcount`) separa os dois.
2. Porque o atacante tem o cookie de sessão, que já passou pelo MFA. É preciso revogar as sessões e tokens do
   usuário, além de trocar a senha.
3. Regras que movem para pastas pouco olhadas (RSS, Arquivo Morto) ou apagam mensagens com palavras como
   "fatura", "pagamento" ou "boleto", e regras de encaminhamento para fora. Elas escondem do usuário as respostas
   da fraude em andamento.

</details>

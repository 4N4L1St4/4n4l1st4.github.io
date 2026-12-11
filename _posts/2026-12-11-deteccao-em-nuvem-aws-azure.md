---
title: "Detecção em nuvem: AWS CloudTrail e GuardDuty, Microsoft Defender for Cloud"
icone: cloud-arrow-up
date: 2026-12-10 22:30:00 -0300
categories: [Blue Team, N3]
tags: [blue team, nuvem, aws, cloudtrail, guardduty, azure, defender for cloud]
description: "Os logs que importam na AWS e no Azure, os ataques mais comuns a contas de nuvem (chaves vazadas, roubo de credenciais da instância, mineração, desligar logs), os achados do GuardDuty e do Defender for Cloud e como investigar com consultas."
image:
  path: /assets/img/posts/deteccao-em-nuvem-aws-azure.webp
  alt: "Capa: Detecção em nuvem: AWS CloudTrail e GuardDuty, Microsoft Defender for Cloud"
---

A aula de [Entra ID e Microsoft 365](/posts/investigacao-entra-id-m365/) tratou da identidade e do e-mail. Aqui o
foco é a **infraestrutura em nuvem**: contas AWS e assinaturas Azure onde rodam máquinas, bancos, buckets e
funções. Nela, o "perímetro" é a API do provedor: quem tem uma chave de acesso válida pode criar, ler e apagar
recursos de qualquer lugar do mundo.

## Os logs essenciais

| Provedor | Log | O que registra |
|---|---|---|
| AWS | **CloudTrail** | Toda chamada de API: quem (usuário, papel), de onde (IP, *user-agent*), o quê, resultado |
| AWS | VPC Flow Logs | Conexões de rede das interfaces |
| AWS | Logs de acesso do S3, CloudTrail *data events* | Leitura e escrita de objetos (exfiltração de buckets) |
| Azure | **Activity Log** | Operações de gerenciamento nos recursos |
| Azure | Logs de diagnóstico dos recursos | Acesso a Key Vault, Storage, bancos |
| Azure | Entra ID (sign-ins e audit) | Identidades, inclusive *service principals* |

> Garanta que o CloudTrail esteja ativo em **todas as regiões** (inclusive as que a empresa não usa: atacantes
> criam recursos lá justamente por isso) e gravando em um bucket de outra conta, com acesso restrito. Sem isso,
> o atacante apaga as próprias pegadas.
{: .prompt-warning }

## Ataques mais comuns

| Ataque | Como acontece | Rastro |
|---|---|---|
| **Chave de acesso vazada** | Chave de usuário IAM em código público, imagem de container ou máquina comprometida | Chamadas com a chave de IPs e *user-agents* incomuns; primeiro passo costuma ser `GetCallerIdentity` |
| **Roubo de credenciais da instância** | Falha de SSRF em uma aplicação lê o serviço de metadados (`169.254.169.254`) e obtém as credenciais temporárias do papel da máquina | Credenciais do papel da instância usadas **fora** da AWS |
| **Reconhecimento** | Listar usuários, papéis, buckets, permissões | Rajadas de `List*`, `Describe*`, `Get*` em pouco tempo, muitas com `AccessDenied` |
| **Persistência** | Criar usuário, chave de acesso, papel com confiança externa | `CreateUser`, `CreateAccessKey`, `UpdateAssumeRolePolicy` |
| **Desligar defesas** | Parar o CloudTrail, apagar detectores, mudar regras de log | `StopLogging`, `DeleteTrail`, `DeleteDetector`, `PutEventSelectors` |
| **Exfiltração de dados** | Tornar bucket público, copiar snapshots para outra conta | `PutBucketPolicy`, `PutBucketAcl`, `ModifySnapshotAttribute` |
| **Mineração de criptomoedas** | Criar muitas máquinas grandes, inclusive com GPU, em várias regiões | `RunInstances` em massa, picos de custo, DNS para pools de mineração |

## GuardDuty e Defender for Cloud

São os detectores nativos. Valem pelo custo baixo e por usarem fontes que você não teria de outro jeito.

**AWS GuardDuty** analisa CloudTrail, VPC Flow Logs e DNS e gera achados com nomes que já dizem o tipo de ameaça.
Exemplos:

- `UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS`: credenciais de uma instância usadas
  fora da AWS (o roubo via metadados acima);
- `Recon:IAMUser/MaliciousIPCaller`: chamadas de reconhecimento de IP conhecido como malicioso;
- `CryptoCurrency:EC2/BitcoinTool.B!DNS`: instância consultando domínios de mineração;
- `Stealth:IAMUser/CloudTrailLoggingDisabled`: CloudTrail desligado.

**Microsoft Defender for Cloud** faz o equivalente no Azure (e também em AWS e GCP conectados): recomendações de
configuração (CSPM) e alertas de ameaça para máquinas, storage, Key Vault, bancos e containers.

Envie os achados dos dois ao SIEM e trate como qualquer alerta: triagem, enriquecimento, caso.

## Investigando com consultas

O CloudTrail pode ser consultado pelo **CloudTrail Lake** ou pelo **Athena** (SQL sobre os arquivos no S3). Exemplo:
o que uma chave suspeita fez nas últimas 24 horas.

```sql
SELECT eventtime, eventsource, eventname, awsregion, sourceipaddress, useragent, errorcode
FROM cloudtrail_logs
WHERE useridentity.accesskeyid = 'AKIAEXEMPLO000000000'
  AND eventtime > to_iso8601(current_timestamp - interval '1' day)
ORDER BY eventtime;
```

Chamadas sensíveis feitas por qualquer identidade, para um alerta no SIEM:

```sql
SELECT eventtime, useridentity.arn, eventname, sourceipaddress
FROM cloudtrail_logs
WHERE eventname IN ('StopLogging', 'DeleteTrail', 'DeleteDetector', 'CreateAccessKey',
                    'CreateUser', 'PutBucketPolicy', 'UpdateAssumeRolePolicy', 'ModifySnapshotAttribute')
ORDER BY eventtime DESC;
```

No Azure, o equivalente no Sentinel:

```text
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue has_any ("roleAssignments/write", "diagnosticSettings/delete", "storageAccounts/listKeys")
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup, ActivityStatusValue
```

## Resposta a uma chave comprometida (AWS)

1. **Desativar** a chave (`aws iam update-access-key --status Inactive`), não apagar ainda: apagar dificulta a
   investigação.
2. Se for papel de instância, **revogar sessões ativas** do papel (política que nega tokens emitidos antes de agora).
3. Levantar no CloudTrail tudo o que a chave fez, em **todas** as regiões.
4. Remover persistências: usuários, chaves, papéis e políticas criados pelo atacante.
5. Apagar recursos criados (máquinas de mineração) e checar custos.
6. Descobrir a origem do vazamento (repositório, imagem, aplicação vulnerável a SSRF) e corrigir.

## Prevenção que mais rende

- Nenhuma chave de longa duração para pessoas: acesso por SSO com credenciais temporárias.
- **IMDSv2** obrigatório nas instâncias AWS (bloqueia a maior parte do roubo de credenciais por SSRF).
- Bloqueio de acesso público ao S3 no nível da conta.
- Políticas da organização (SCPs na AWS, Azure Policy) que impedem desligar logs e usar regiões não autorizadas.
- Varredura de segredos nos repositórios e nas imagens de container.

## Teste seu conhecimento

1. Por que ativar o CloudTrail em regiões que a empresa não usa?
2. O que indica o achado `InstanceCredentialExfiltration.OutsideAWS` e qual a causa mais comum?
3. Por que desativar, e não apagar, a chave comprometida no primeiro momento?

<details markdown="1">
<summary>Respostas</summary>

1. Porque atacantes criam recursos (como máquinas de mineração) justamente em regiões pouco usadas, onde ninguém
   olha. Sem log, essa atividade fica invisível.
2. Que as credenciais temporárias do papel de uma instância foram usadas de fora da AWS. A causa mais comum é uma
   falha de SSRF em uma aplicação que permitiu ler o serviço de metadados.
3. Porque desativar corta o acesso imediatamente e preserva o identificador para a investigação. Apagar pode
   dificultar a correlação dos eventos e não traz benefício adicional na contenção.

</details>

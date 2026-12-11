---
title: "Laboratório de Purple Team: AD, telemetria, SIEM e alvos vulneráveis"
icone: flask
date: 2026-12-11 08:10:00 -0300
categories: [Purple Team, N1]
tags: [purple team, laboratório, active directory, sysmon, wazuh, elastic, isolamento]
description: "Como montar um laboratório para reproduzir técnicas e PoCs com segurança: rede isolada, domínio Active Directory, estações e servidores com Sysmon, SIEM, alvos vulneráveis, snapshots e projetos prontos para acelerar."
image:
  path: /assets/img/posts/laboratorio-purple-team.webp
  alt: "Capa: Laboratório de Purple Team: AD, telemetria, SIEM e alvos vulneráveis"
---

O laboratório é o lugar onde o Purple Team pode **errar sem consequência**. É ali que você reproduz um PoC, vê
exatamente que logs a técnica gera e ajusta a regra antes de levar qualquer teste para perto da produção. Um bom
laboratório se parece o suficiente com a empresa para os resultados valerem.

## Arquitetura mínima

```text
                 ┌──────────── rede isolada do laboratório (10.10.0.0/24) ────────────┐
                 │                                                                     │
  ┌──────────┐   │  ┌────────────┐  ┌────────────┐  ┌────────────┐  ┌─────────────┐   │
  │ Hospedeiro│──┼─▶│ DC01       │  │ WS01, WS02 │  │ SRV01      │  │ SIEM        │   │
  │ (hipervisor)│ │  │ Windows    │  │ Windows 11 │  │ Windows    │  │ Wazuh ou    │   │
  └──────────┘   │  │ Server, AD │  │ Sysmon, EDR│  │ Server, IIS│  │ Elastic     │   │
                 │  └────────────┘  └────────────┘  └────────────┘  └─────────────┘   │
                 │  ┌────────────┐  ┌────────────┐                                     │
                 │  │ Operador   │  │ Alvos      │   saída à internet: bloqueada ou    │
                 │  │ Linux      │  │ vulneráveis│   só por proxy controlado           │
                 │  └────────────┘  └────────────┘                                     │
                 └─────────────────────────────────────────────────────────────────────┘
```

| Componente | Função |
|---|---|
| **Controlador de domínio** | Active Directory com usuários, grupos, GPOs e algumas más configurações de propósito |
| **Estações** Windows 10/11 | Onde a maioria das técnicas roda; Sysmon + agente do SIEM + EDR se houver licença de teste |
| **Servidor** Windows ou Linux | Aplicações, compartilhamentos, serviços web |
| **SIEM** | Wazuh ou Elastic Stack recebendo tudo; mesmas regras usadas na produção, quando possível |
| **Máquina do operador** | Linux com as ferramentas de teste (Atomic Red Team via PowerShell, Caldera, scanners) |
| **Alvos vulneráveis** | Máquinas e aplicações com falhas conhecidas para reproduzir PoCs |

Para começar, um único computador com 32 GB de RAM e Proxmox, VirtualBox ou Hyper-V suporta DC, duas estações,
um servidor e o SIEM.

## Isolamento e segurança

> O laboratório vai rodar código malicioso e PoCs de terceiros. Ele **não pode** ter rota para a rede da empresa
> nem para a sua rede doméstica, e o hospedeiro não deve ser usado para mais nada sensível.
{: .prompt-danger }

- Rede virtual **interna** (sem ponte com a placa física). Se precisar de internet para atualizar, use uma
  interface temporária ou um proxy que você liga e desliga.
- Contas e senhas **exclusivas** do laboratório; nunca reutilize credenciais reais.
- **Snapshots** de todas as VMs no estado limpo, para voltar depois de cada teste.
- Licenças de avaliação (Windows Server e Windows têm versões de avaliação de 90 a 180 dias).

## Telemetria igual à da produção

O valor do laboratório está em mostrar o que **a sua** defesa vê. Configure:

- **Sysmon** com a mesma configuração usada na empresa (aula de [Sysmon](/posts/sysmon/));
- **auditoria avançada do Windows** por GPO: criação de processo com linha de comando (4688), logon (4624/4625),
  Kerberos (4768/4769), mudanças em contas e grupos, tarefas e serviços;
- **log de blocos de script do PowerShell** (4104) e *module logging*;
- encaminhamento para o SIEM com as **mesmas regras** da produção (exporte do repositório de detecções).

## Alvos vulneráveis para reproduzir PoCs

| Recurso | Uso |
|---|---|
| **Vulhub** | Dezenas de ambientes Docker, cada um com uma CVE conhecida e instruções de reprodução |
| **Metasploitable 2 e 3** | Máquinas propositalmente vulneráveis (Linux e Windows) |
| **DVWA, OWASP Juice Shop, WebGoat** | Aplicações web vulneráveis para ataques web |
| **GOAD** (*Game of Active Directory*) | Laboratório de AD com várias florestas e más configurações |
| Versão antiga do software da empresa | Instalar a versão vulnerável de um produto real para testar o PoC e depois atualizar |

Exemplo com o Vulhub, que facilita reproduzir uma CVE específica:

```bash
git clone --depth 1 https://github.com/vulhub/vulhub.git
cd vulhub/<produto>/<CVE-ano-número>
docker compose up -d       # sobe a versão vulnerável
# siga o README do diretório para reproduzir e observe os logs no SIEM
docker compose down -v     # desmonta tudo
```

## Projetos que aceleram

- **DetectionLab** (arquivado, mas ainda útil como referência) e **Splunk Attack Range**: constroem automaticamente
  um ambiente com AD, Sysmon e SIEM.
- **GOAD**: AD completo e vulnerável, com scripts de provisionamento.
- **Ludus**: plataforma para criar laboratórios a partir de arquivos de configuração.

## Rotina de uso

1. Restaurar snapshots limpos.
2. Conferir que a telemetria chega ao SIEM (um evento de teste simples).
3. Executar o teste planejado e anotar o horário exato.
4. Observar o que foi registrado, alertado ou bloqueado.
5. Ajustar regras e repetir.
6. Registrar o resultado e restaurar os snapshots.

## Teste seu conhecimento

1. Por que a rede do laboratório não deve ter ponte com a rede física?
2. Por que o laboratório deve usar a mesma configuração de Sysmon e as mesmas regras da produção?
3. Para que servem projetos como o Vulhub?

<details markdown="1">
<summary>Respostas</summary>

1. Porque o laboratório executa código malicioso e PoCs de terceiros; uma ponte permitiria que eles atingissem a
   rede da empresa ou a doméstica.
2. Para que o resultado do teste mostre o que a defesa real veria. Configurações diferentes geram conclusões que não
   valem para a produção.
3. Para subir rapidamente a versão vulnerável de um software com uma CVE específica e reproduzir o PoC de forma
   controlada.

</details>

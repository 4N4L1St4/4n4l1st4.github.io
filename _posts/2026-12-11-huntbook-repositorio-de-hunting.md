---
title: "Huntbook: um repositório de caçadas versionado no Git"
icone: book-bookmark
date: 2026-12-10 18:40:00 -0300
categories: [Blue Team, N2]
tags: [blue team, threat hunting, huntbook, git, sigma, detection as code]
description: "Como organizar hipóteses, consultas, fontes de dados e resultados de hunting em um repositório Git: estrutura de pastas, modelo de caçada, validação automática das regras e métricas para mostrar o valor do trabalho."
image:
  path: /assets/img/posts/huntbook-repositorio-de-hunting.webp
  alt: "Capa: Huntbook: um repositório de caçadas versionado no Git"
---

Uma caçada que fica só na cabeça de quem fez, ou em uma aba esquecida do SIEM, se perde. O **huntbook** é a
biblioteca do time: cada caçada documentada com hipótese, consultas, fontes de dados, o que foi encontrado e o
que virou detecção. Guardado em um **repositório Git**, ele ganha histórico, revisão por pares e validação
automática. É o primeiro passo para tratar detecção como código (*detection as code*).

## Por que Git

- **Histórico:** quem mudou a consulta, quando e por quê.
- **Revisão:** toda regra nova passa por *pull request* e é revisada por outra pessoa antes de entrar no SIEM.
- **Validação automática:** a cada mudança, um pipeline confere a sintaxe das regras Sigma.
- **Portabilidade:** o conhecimento não depende do SIEM atual. Trocar de ferramenta vira conversão, não
  reescrita.
- **Portfólio:** uma versão pública, sem dados internos, mostra seu trabalho (veja
  [treino prático e portfólio](/posts/treino-pratico-blue-team/)).

> Repositórios com consultas reais da empresa revelam nomes de servidores, contas e lacunas de detecção. Mantenha
> o huntbook interno **privado**. Para o portfólio, publique versões genéricas, com nomes e IPs de exemplo.
{: .prompt-danger }

## Estrutura sugerida

```text
huntbook/
├── README.md                 # como usar, convenções, índice
├── hunts/
│   ├── H-001-lsass-acesso-memoria.md
│   ├── H-002-servicos-raros.md
│   └── H-003-beaconing-dns.md
├── consultas/
│   ├── splunk/
│   ├── kql/
│   └── esql/
├── deteccoes/                # regras Sigma que nasceram das caçadas
│   └── win_lsass_acesso_incomum.yml
├── fontes/
│   └── inventario-de-dados.md   # que logs existem, de onde, com que retenção
├── baselines/
│   └── processos-pai-powershell.csv
└── .github/workflows/
    └── validar.yml
```

## Modelo de caçada

Cada arquivo em `hunts/` segue o mesmo modelo. Ele combina o PEAK e o ABLE vistos na aula de
[hunting por comportamento](/posts/hunting-por-comportamento/):

```markdown
# H-002 Serviços raros instalados em servidores

| Campo        | Valor                                             |
|--------------|---------------------------------------------------|
| Status       | Concluída (repetir trimestralmente)               |
| Tipo         | Hipótese                                          |
| ATT&CK       | T1543.003, T1569.002                              |
| Autor        | J. Lima                                           |
| Última vez   | 2026-12-08                                        |

## Hipótese (ABLE)
- Ator: operadores de ransomware
- Comportamento: instalam serviços para executar ferramentas remotamente (PsExec e similares)
- Local: servidores Windows
- Evidência: System 7045 com serviço presente em poucas máquinas

## Dados necessários
- System 7045 de todos os servidores (retenção mínima 90 dias) - OK
- Sysmon 1 para ver o processo do serviço - OK em 80% dos servidores (lacuna registrada)

## Consultas
- Splunk: consultas/splunk/H-002.spl
- KQL: consultas/kql/H-002.kql

## Resultados
- 412 serviços únicos; 9 em uma única máquina; 7 explicados (agentes, drivers de backup)
- 2 escalados: serviço com nome aleatório apontando para C:\Windows\Temp (incidente 2026-031)

## Desdobramentos
- Regra criada: deteccoes/win_servico_em_pasta_temporaria.yml
- Exceções documentadas: baselines/servicos-aprovados.csv
- Lacuna: Sysmon ausente em 12 servidores (chamado aberto)
```

## Fontes de dados: o inventário

Uma caçada só é possível se o dado existe. Mantenha em `fontes/` uma tabela simples e atualizada:

| Fonte | Cobertura | Retenção | Índice / tabela | Observação |
|---|---|---|---|---|
| Sysmon | 95% das estações, 80% dos servidores | 90 dias | `sysmon` | Config v4.2 (repositório interno) |
| Security dos DCs | 100% | 180 dias | `wineventlog` | 4688 sem linha de comando |
| Proxy | 100% da navegação | 30 dias | `proxy` | Sem inspeção de TLS em bancos |
| DNS | Servidores internos | 30 dias | `dns` | Sem DoH bloqueado |

Essa tabela responde rápido ao "dá para caçar isso?" e mostra as lacunas para a gestão.

## Validação automática

Um *workflow* simples do GitHub Actions confere toda regra Sigma a cada mudança:

```yaml
name: validar
on: [push, pull_request]
jobs:
  sigma:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: '3.12'
      - run: pip install sigma-cli pysigma-backend-splunk
      - run: sigma check deteccoes/
      - run: sigma convert -t splunk --without-pipeline deteccoes/ > /dev/null
```

O mesmo vale para GitLab CI ou outro servidor de integração contínua. Times mais maduros vão além: o pipeline
publica as regras aprovadas direto no SIEM pela API.

## Métricas que mostram valor

O hunting é difícil de medir porque "não achei nada" também é resultado. Estas métricas funcionam bem:

- caçadas concluídas por mês;
- **detecções automáticas criadas** a partir de caçadas (a mais importante);
- incidentes descobertos por hunting (e não por alerta);
- lacunas de dados encontradas e corrigidas;
- técnicas do ATT&CK cobertas antes e depois (camada do Navigator gerada a partir das tags).

## Por onde começar

1. Crie o repositório com a estrutura acima e o README com as convenções.
2. Documente as três caçadas da aula de hunting por comportamento no modelo.
3. Faça o inventário de fontes de dados, mesmo que incompleto.
4. Ligue a validação automática.
5. Combine com o time: toda caçada nova entra no repositório; toda regra passa por *pull request*.

## Teste seu conhecimento

1. Qual a vantagem de manter as regras de detecção em Git em vez de só no SIEM?
2. Para que serve o inventário de fontes de dados?
3. Qual métrica de hunting melhor mostra o valor do trabalho para o SOC?

<details markdown="1">
<summary>Respostas</summary>

1. Histórico de mudanças, revisão por pares, validação automática a cada alteração e independência do SIEM (a
   regra Sigma pode ser convertida para outra ferramenta).
2. Para saber rapidamente se uma caçada é possível, com que cobertura e retenção, e para tornar visíveis as
   lacunas de log que precisam ser corrigidas.
3. O número de detecções automáticas criadas a partir das caçadas, porque mostra o conhecimento virando proteção
   permanente.

</details>

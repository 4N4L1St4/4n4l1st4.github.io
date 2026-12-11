---
title: "Automação de testes do Purple Team: detecções como código com teste e reteste"
icone: robot
date: 2026-12-11 09:40:00 -0300
categories: [Purple Team, N2]
tags: [purple team, automação, python, detection as code, atomic red team, ci, reteste]
description: "Como automatizar a validação: executar testes atômicos, consultar o SIEM e comparar com o resultado esperado, guardar casos de teste junto de cada regra, rodar em pipeline e automatizar o reteste de vulnerabilidades corrigidas."
image:
  path: /assets/img/posts/automacao-de-testes-purple.webp
  alt: "Capa: Automação de testes do Purple Team: detecções como código com teste e reteste"
---

Testar à mão funciona para um exercício. Para manter dezenas de regras e centenas de vulnerabilidades sob controle,
o Purple Team precisa de **automação**: cada regra com seu teste, executado sempre que algo muda, e cada correção
de vulnerabilidade retestada sem depender de alguém lembrar.

## Duas camadas de teste

| Camada | O que testa | Como |
|---|---|---|
| **Teste da lógica da regra** | A regra casa com o evento certo e não casa com o errado | Eventos de exemplo injetados no motor (ex.: `wazuh-logtest`, conversão do Sigma + consulta em dados de teste) |
| **Teste de ponta a ponta** | A técnica executada gera o log, o log chega ao SIEM e a regra dispara | Executar a técnica no laboratório e consultar o SIEM |

A primeira é rápida e roda a cada alteração no repositório. A segunda é mais lenta e roda periodicamente, porque
pega problemas de coleta, de parser e de agente.

## Casos de teste junto da regra

No repositório de detecções (aula de [huntbook](/posts/huntbook-repositorio-de-hunting/)), cada regra ganha uma
pasta com o que é preciso para testá-la:

```text
deteccoes/
└── win-tarefa-agendada-suspeita/
    ├── regra.yml              # Sigma
    ├── teste.yml              # como gerar e o que esperar
    ├── positivo.json          # evento que DEVE disparar
    └── negativo.json          # evento legítimo que NÃO deve disparar
```

Exemplo de `teste.yml`:

```yaml
tecnica: T1053.005
atomic:
  tecnica: T1053.005
  teste: "Scheduled Task Startup Script"   # nome do teste atômico, mais estável que o número
janela_minutos: 10
esperado:
  regra: "Tarefa agendada executando de pasta de usuário"
  minimo_alertas: 1
```

## O orquestrador

Um script simples executa o teste remoto, espera e consulta o SIEM. Exemplo em Python com o Elasticsearch (para
outro SIEM, troque a função de consulta):

```python
import datetime as dt
import subprocess
import time

import yaml
from elasticsearch import Elasticsearch

es = Elasticsearch('https://siem-lab:9200', api_key='CHAVE_SOMENTE_LEITURA', verify_certs=True)


def executa_atomic(host, tecnica, nome_teste):
    cmd = (f"Invoke-AtomicTest {tecnica} -TestNames '{nome_teste}' -Session (New-PSSession {host}); "
           f"Start-Sleep 5; Invoke-AtomicTest {tecnica} -TestNames '{nome_teste}' -Cleanup -Session (New-PSSession {host})")
    subprocess.run(['pwsh', '-NoProfile', '-Command', cmd], check=True, timeout=300)


def conta_alertas(regra, desde):
    q = {'bool': {'filter': [
        {'term': {'kibana.alert.rule.name': regra}},
        {'range': {'@timestamp': {'gte': desde.isoformat()}}},
    ]}}
    return es.count(index='.alerts-security.alerts-default', query=q)['count']


def valida(pasta, host='WS01'):
    t = yaml.safe_load(open(f'{pasta}/teste.yml'))
    inicio = dt.datetime.now(dt.timezone.utc)
    executa_atomic(host, t['atomic']['tecnica'], t['atomic']['teste'])
    prazo = inicio + dt.timedelta(minutes=t['janela_minutos'])
    while dt.datetime.now(dt.timezone.utc) < prazo:
        n = conta_alertas(t['esperado']['regra'], inicio)
        if n >= t['esperado']['minimo_alertas']:
            return 'ALERTADO', n
        time.sleep(30)
    return 'FALHOU', 0


print(valida('deteccoes/win-tarefa-agendada-suspeita'))
```

Pontos importantes:

- a chave do SIEM é **somente leitura**, e o script roda só contra o laboratório;
- o teste sempre executa a **limpeza** (`-Cleanup`);
- a espera respeita o atraso de ingestão do SIEM (às vezes alguns minutos).

## Rodando em pipeline

Em um repositório Git com CI (GitHub Actions, GitLab CI, Jenkins):

1. A cada *pull request*: validação de sintaxe do Sigma, conversão para o SIEM e teste da lógica com
   `positivo.json` e `negativo.json`.
2. Toda noite: testes de ponta a ponta no laboratório para todas as regras; relatório com as que falharam.
3. Uma regra que falha no teste de ponta a ponta abre um chamado automaticamente para a engenharia de detecção.

## Automação do reteste de vulnerabilidades

O mesmo princípio vale para a gestão de vulnerabilidades: quando um chamado de correção é fechado, um processo
automático roda a verificação correspondente (aula de [validar exposição](/posts/validar-exposicao-sem-dano/)) e
reabre o chamado se a falha continuar.

```bash
#!/usr/bin/env bash
# reteste.sh CVE-ID alvo  ->  sai com 0 se corrigido, 1 se ainda vulnerável
set -euo pipefail
cve="$1"; alvo="$2"
saida=$(nuclei -u "$alvo" -id "$cve" -etags intrusive,dos -rl 5 -silent -jsonl || true)
if [ -n "$saida" ]; then
  echo "AINDA VULNERÁVEL: $cve em $alvo"; exit 1
fi
echo "Corrigido (verificação não encontrou a falha): $cve em $alvo"
```

> "A verificação não encontrou a falha" não é prova absoluta de correção: a verificação pode não cobrir todas as
> variações. Para vulnerabilidades críticas, complemente com o reteste do PoC no laboratório e a checagem da
> versão instalada.
{: .prompt-warning }

## Teste seu conhecimento

1. Qual a diferença entre testar a lógica da regra e testar de ponta a ponta?
2. Por que guardar um evento negativo junto da regra?
3. Por que o script de validação precisa respeitar uma janela de espera?

<details markdown="1">
<summary>Respostas</summary>

1. O teste de lógica verifica se a regra casa com eventos de exemplo; o de ponta a ponta verifica toda a cadeia:
   a técnica gera o log, o log chega ao SIEM e a regra dispara.
2. Para garantir que mudanças na regra não a façam disparar com atividade legítima conhecida, evitando falsos
   positivos.
3. Porque há atraso entre o evento acontecer e o alerta aparecer no SIEM (coleta, ingestão, agendamento da regra).

</details>

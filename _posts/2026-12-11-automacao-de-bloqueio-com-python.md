---
title: "Python para automação defensiva: lista de bloqueio do MISP ao firewall com segurança"
icone: code
date: 2026-12-10 22:50:00 -0300
categories: [Blue Team, N3]
tags: [blue team, python, automação, misp, firewall, edl, ioc]
description: "Um projeto completo de automação no nível N3: gerar uma lista de bloqueio a partir do MISP com validação, lista de proteção, validade dos indicadores, modo de simulação e registro, publicada como lista externa para o firewall."
image:
  path: /assets/img/posts/automacao-de-bloqueio-com-python.webp
  alt: "Capa: Python para automação defensiva: lista de bloqueio do MISP ao firewall com segurança"
---

No N1 você viu [Python para o analista](/posts/python-para-seguranca/): ler logs, extrair IOCs, chamar APIs. No N3,
o desafio é escrever automação que **roda sozinha em produção sem causar incidente**. Bloquear IPs
automaticamente é o exemplo clássico: feito com cuidado, corta ataques em minutos; feito sem cuidado, bloqueia o
DNS do Google, o servidor de e-mail ou um cliente importante.

## O desenho

Em vez de o script entrar no firewall e alterar regras (arriscado e dependente de cada fabricante), a abordagem
mais segura é a **lista externa**:

```text
MISP ──▶ script (valida, filtra, expira) ──▶ arquivo bloqueio.txt ──▶ servidor web interno ──▶ firewall
                                                                        (somente leitura)        consulta a cada N min
```

Os principais firewalls suportam isso: o FortiGate chama de *External Block List / Threat Feed*, o Palo Alto de
*External Dynamic List*, e outros têm recursos equivalentes. O firewall só **lê** a lista; a regra que a usa é
criada uma vez, à mão e revisada.

## Regras de segurança da automação

1. **Lista de proteção** (nunca bloquear): faixas privadas, IPs da própria empresa, DNS e serviços críticos,
   grandes provedores de nuvem e CDN usados pelo negócio.
2. **Validação:** só IPs e redes válidos; rejeitar faixas grandes demais (um `/8` por engano bloqueia milhões de
   endereços).
3. **Validade:** cada indicador expira (por exemplo, 30 dias) se não for revisto.
4. **Limite de tamanho e de variação:** se a lista dobrar de tamanho de uma vez, parar e avisar, em vez de publicar.
5. **Modo de simulação** (`--simular`) que mostra o que mudaria sem publicar.
6. **Registro** de cada execução: quantos entraram, saíram, foram rejeitados e por quê.

## O script

```python
#!/usr/bin/env python3
"""Gera a lista de bloqueio de IPs a partir do MISP, com validação e lista de proteção."""
import argparse
import datetime as dt
import ipaddress
import json
import logging
import os
import sys

from pymisp import PyMISP

SAIDA = '/srv/listas/bloqueio.txt'
ESTADO = '/var/lib/bloqueio/estado.json'
VALIDADE_DIAS = 30
MENOR_PREFIXO = 24            # nunca bloquear redes maiores que /24
VARIACAO_MAXIMA = 0.5         # para se a lista crescer mais de 50% de uma vez

PROTEGIDAS = [ipaddress.ip_network(r) for r in (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '100.64.0.0/10',
    '8.8.8.8/32', '8.8.4.4/32', '1.1.1.1/32',           # DNS públicos usados pela empresa
    '203.0.113.0/24',                                    # faixa pública da própria empresa (exemplo)
)]

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
log = logging.getLogger('bloqueio')


def valida(valor):
    """Devolve a rede normalizada ou levanta ValueError com o motivo."""
    rede = ipaddress.ip_network(valor.strip(), strict=False)
    if rede.version == 4 and rede.prefixlen < MENOR_PREFIXO:
        raise ValueError(f'rede grande demais (/{rede.prefixlen})')
    if not rede.is_global:
        raise ValueError('endereço não público')
    for p in PROTEGIDAS:
        if rede.overlaps(p):
            raise ValueError(f'sobrepõe a rede protegida {p}')
    return str(rede)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--simular', action='store_true', help='mostra as mudanças sem publicar')
    args = ap.parse_args()

    misp = PyMISP(os.environ['MISP_URL'], os.environ['MISP_KEY'], ssl=True)
    atributos = misp.search(controller='attributes', type_attribute=['ip-dst', 'ip-src'],
                            to_ids=True, last=f'{VALIDADE_DIAS}d', enforce_warninglist=True, pythonify=True)

    novos, rejeitados = set(), []
    for a in atributos:
        try:
            novos.add(valida(a.value))
        except ValueError as e:
            rejeitados.append((a.value, str(e)))

    anteriores = set(json.load(open(ESTADO))) if os.path.exists(ESTADO) else set()
    entram, saem = novos - anteriores, anteriores - novos
    log.info('total=%d entram=%d saem=%d rejeitados=%d', len(novos), len(entram), len(saem), len(rejeitados))
    for valor, motivo in rejeitados:
        log.warning('rejeitado %s: %s', valor, motivo)

    if anteriores and len(novos) > len(anteriores) * (1 + VARIACAO_MAXIMA):
        log.error('lista cresceu demais (%d -> %d); nada publicado', len(anteriores), len(novos))
        sys.exit(2)

    if args.simular:
        print('\n'.join(f'+ {x}' for x in sorted(entram)) or '(nada entra)')
        print('\n'.join(f'- {x}' for x in sorted(saem)) or '(nada sai)')
        return

    temporario = SAIDA + '.tmp'
    with open(temporario, 'w') as f:
        f.write(f'# gerado em {dt.datetime.now(dt.timezone.utc).isoformat()} - {len(novos)} entradas\n')
        f.write('\n'.join(sorted(novos)) + '\n')
    os.replace(temporario, SAIDA)               # troca atômica: o firewall nunca lê arquivo pela metade
    json.dump(sorted(novos), open(ESTADO, 'w'))
    log.info('publicado em %s', SAIDA)


if __name__ == '__main__':
    main()
```

Pontos que fazem diferença:

- `ipaddress` resolve validação, normalização e sobreposição de redes sem expressões regulares;
- `is_global` já descarta faixas privadas e reservadas, e a lista `PROTEGIDAS` cobre o que é específico da empresa;
- `enforce_warninglist=True` aplica as listas de valores benignos do MISP;
- o arquivo é escrito em um temporário e trocado com `os.replace`, de forma atômica;
- a trava de variação impede que um erro no MISP (ou um evento importado por engano) bloqueie meio mundo.

## Colocando em produção

1. Rodar com `--simular` por uma ou duas semanas e revisar as mudanças diárias.
2. Agendar (cron ou timer do systemd) a cada 15 ou 30 minutos, com usuário sem privilégios e chave do MISP só de
   leitura.
3. Servir o arquivo por HTTPS **só para os firewalls** (restrição de IP no servidor web).
4. No firewall, criar a lista externa e **uma** regra de bloqueio que a usa, com log ativado.
5. Monitorar: alerta se o script falhar, se a lista não for atualizada há mais de uma hora ou se houver bloqueios
   em massa de tráfego legítimo (pico de chamados).
6. Ter um procedimento de **desbloqueio rápido**: remover o atributo no MISP (ou marcá-lo como falso positivo) e
   rodar o script.

## Testes

Funções puras como `valida` são fáceis de testar. Um teste mínimo com `pytest`:

```python
import pytest
from bloqueio import valida

def test_aceita_ip_publico():
    assert valida('198.51.100.23') == '198.51.100.23/32'

@pytest.mark.parametrize('valor', ['10.1.2.3', '8.8.8.8', '198.51.0.0/16', '203.0.113.10'])
def test_rejeita_protegidos_e_redes_grandes(valor):
    with pytest.raises(ValueError):
        valida(valor)
```

> Atenção: `198.51.100.0/24` e `203.0.113.0/24` são faixas reservadas para documentação, então `is_global` as
> considera não públicas. Para testar o caso positivo com esses exemplos, ajuste a função ou use IPs reais de
> teste no seu ambiente.
{: .prompt-info }

## Teste seu conhecimento

1. Por que publicar uma lista externa é mais seguro do que o script alterar regras no firewall?
2. Para que serve a trava de variação máxima?
3. Por que a escrita do arquivo usa um temporário e `os.replace`?

<details markdown="1">
<summary>Respostas</summary>

1. Porque o firewall só lê uma lista dentro de uma regra criada e revisada por pessoas. O script não tem permissão
   para mudar a política, e um erro afeta apenas o conteúdo da lista, que pode ser corrigido rapidamente.
2. Para impedir que um erro na fonte (evento importado por engano, feed corrompido) faça a lista crescer de repente
   e bloqueie tráfego legítimo em massa.
3. Para que a troca seja atômica: o firewall nunca lê um arquivo incompleto no meio da escrita.

</details>

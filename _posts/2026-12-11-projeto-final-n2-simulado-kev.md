---
title: "Projeto final do N2: simulado de incidente a partir de uma falha do KEV"
icone: trophy
date: 2026-12-10 19:20:00 -0300
categories: [Blue Team, N2]
tags: [blue team, simulado, cisa kev, epss, vulnerabilidades, resposta a incidentes]
description: "Como priorizar vulnerabilidades com o catálogo KEV e o EPSS, e um simulado completo que junta todo o N2: da falha explorada em um servidor exposto ao relatório executivo, com injects, perguntas e critérios de avaliação."
image:
  path: /assets/img/posts/projeto-final-n2-simulado-kev.webp
  alt: "Capa: Projeto final do N2: simulado de incidente a partir de uma falha do KEV"
---

Este projeto fecha o N2 juntando tudo: inteligência, hunting, logs avançados, forense, contenção, automação e
relatório. O cenário começa onde muitos incidentes reais começam: uma **vulnerabilidade conhecida e explorada**
em um sistema exposto, que não foi corrigida a tempo. Por isso, antes do simulado, vem a ferramenta que ajuda a
evitar esse cenário: o **catálogo KEV**.

## Priorizando vulnerabilidades: KEV e EPSS

Todo mês saem milhares de CVEs. Corrigir por CVSS (a nota de gravidade) não funciona: há notas 9 e 10 demais, e
a maioria nunca será explorada. Duas fontes respondem a pergunta que importa, **"isso está sendo explorado?"**:

| Fonte | O que é | Como usar |
|---|---|---|
| **CISA KEV** | Catálogo de vulnerabilidades com **exploração confirmada** em ataques reais, com prazo de correção para órgãos dos EUA e indicação de uso por ransomware | Tudo que está no KEV e existe no seu ambiente é prioridade máxima, principalmente se exposto à internet |
| **EPSS** (FIRST) | Probabilidade, de 0 a 1, de a CVE ser explorada nos próximos 30 dias, calculada diariamente | Desempatar o que não está no KEV: EPSS alto sobe na fila |

Uma ordem prática:

1. No KEV **e** exposto à internet → corrigir ou mitigar em dias.
2. No KEV, interno → semanas.
3. EPSS alto (por exemplo, acima de 0,1) → próximo ciclo.
4. O resto → pela janela normal de atualização, usando o CVSS para ordenar.

### Cruzando o inventário com o KEV

O catálogo tem um feed JSON público. Um script curto cruza as CVEs do seu scanner de vulnerabilidades com o KEV e
busca o EPSS:

```python
import csv

import requests

KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
kev = {v['cveID']: v for v in requests.get(KEV, timeout=30).json()['vulnerabilities']}

# achados.csv: exportação do scanner com as colunas host, cve, exposto (sim/nao)
achados = list(csv.DictReader(open('achados.csv', encoding='utf-8')))

cves = sorted({a['cve'] for a in achados})
epss = {}
for i in range(0, len(cves), 100):        # a API aceita várias CVEs por consulta
    lote = ','.join(cves[i:i + 100])
    r = requests.get('https://api.first.org/data/v1/epss', params={'cve': lote}, timeout=30).json()
    epss.update({d['cve']: float(d['epss']) for d in r['data']})

def prioridade(a):
    no_kev = a['cve'] in kev
    exposto = a['exposto'] == 'sim'
    return (0 if no_kev and exposto else 1 if no_kev else 2, -epss.get(a['cve'], 0))

for a in sorted(achados, key=prioridade)[:20]:
    k = kev.get(a['cve'], {})
    print(a['host'], a['cve'], 'KEV' if k else '-', f"EPSS={epss.get(a['cve'], 0):.3f}",
          'ransomware' if k.get('knownRansomwareCampaignUse') == 'Known' else '')
```

O SOC também usa o KEV de outra forma: quando uma CVE de um produto que a empresa usa entra no catálogo, é hora
de uma **caçada** por sinais de exploração anterior à correção.

## O simulado

### Planejamento

- **Objetivo:** treinar a investigação completa e a tomada de decisão, não "ganhar" do atacante.
- **Participantes:** um facilitador (conhece o roteiro), dois a quatro analistas, alguém no papel de gestor.
- **Formato:** *tabletop* com evidências preparadas (trechos de log, saídas de ferramentas), ou laboratório com os
  eventos gerados de verdade em VMs.
- **Duração:** 3 a 4 horas.
- **Regras:** o facilitador entrega as evidências (*injects*) conforme os analistas pedem e justificam; pedidos
  sem justificativa não recebem dados.

### Cenário

> A empresa usa um appliance de VPN exposto à internet. Há 12 dias, uma falha de execução remota sem
> autenticação nesse produto entrou no catálogo KEV. A correção estava agendada para a próxima janela, em 5 dias.
> Hoje, às 07:50, o EDR de um servidor de arquivos alertou sobre `vssadmin delete shadows`.

### Injects (roteiro do facilitador)

| Hora | Inject | O que se espera da equipe |
|---|---|---|
| 08:00 | Alerta do EDR em SRV-FS01: `vssadmin delete shadows /all /quiet` executado por `svc_backup` | Classificar severidade, abrir caso, decidir contenção imediata |
| 08:20 | (se pedido) Logon de `svc_backup` em SRV-FS01 veio de SRV-APP02, tipo 3, às 07:41 | Pivotar para SRV-APP02, ampliar escopo |
| 08:40 | (se pedido) Sysmon 10 em SRV-APP02: `upd.exe` em `C:\ProgramData` acessou o LSASS às 02:14 | Reconhecer roubo de credenciais; trocar senha de `svc_backup` |
| 09:00 | (se pedido) Logs da VPN: sessão sem usuário vinda de IP de hospedagem às 01:58, seguida de conexão do appliance para SRV-APP02 | Ligar ao KEV: vetor de entrada é a falha do appliance |
| 09:20 | O gestor pergunta se dados de clientes foram afetados | Responder com fatos e lacunas, sem especular |
| 09:40 | (se pedido) Proxy: 3,2 GB enviados de SRV-FS01 para serviço de armazenamento em nuvem às 05:10, por `rclone.exe` | Confirmar exfiltração, acionar jurídico/LGPD |
| 10:00 | Caçada: o mesmo `upd.exe` está em mais alguma máquina? (facilitador: sim, em SRV-APP05, sem execução) | Conter SRV-APP05, buscar persistência |

### Perguntas que a equipe deve responder

1. Qual foi o vetor de entrada e quando o atacante entrou? (dwell time)
2. Quais máquinas e contas foram afetadas?
3. Que técnicas do ATT&CK foram usadas? Monte a camada do Navigator.
4. Houve exfiltração? De quê, quanto, para onde?
5. Que evidências existiam e não geraram alerta? Por quê?
6. Quais ações de contenção, em que ordem, e quem decidiu cada uma?
7. O que precisa ser comunicado, a quem e em que prazo?

### Entregas

- Linha do tempo em UTC com a fonte de cada evento.
- Relatório técnico e resumo executivo, no formato da aula de
  [relatórios](/posts/relatorios-tecnicos-e-executivos/).
- Camada do ATT&CK Navigator com cores para detectado, detectado depois e não detectado.
- Pelo menos **três regras novas** (Sigma) para as lacunas encontradas, com o teste de cada uma, registradas no
  [huntbook](/posts/huntbook-repositorio-de-hunting/).
- Uma recomendação de processo sobre prazos de correção para vulnerabilidades do KEV em sistemas expostos.

### Critérios de avaliação

| Critério | Bom desempenho |
|---|---|
| Escopo | Encontrou SRV-APP02, SRV-APP05 e o appliance antes de encerrar a contenção |
| Contenção | Isolou servidores e trocou a senha de `svc_backup` cedo; contenção coordenada, não peça por peça |
| Evidência | Toda conclusão ligada a um log; fatos separados de avaliações |
| Comunicação | Atualizações regulares ao gestor; jurídico acionado ao confirmar exfiltração |
| Melhoria | Regras e recomendações concretas, com dono e prazo |

## Depois do N2

Se você chegou até aqui, já tem a base de um analista N2: pensa em fases, caça comportamentos, lê Sysmon,
PowerShell e logs de nuvem, coleta e analisa evidências, automatiza com segurança e comunica bem. O próximo nível,
o **Blue Team N3**, entra em engenharia de detecção em escala, forense aprofundada e arquitetura de defesa.
Acompanhe na aba [Trilha](/trilha/).

## Teste seu conhecimento

1. Por que priorizar correções só pelo CVSS não funciona bem?
2. Uma CVE com EPSS de 0,02 está no KEV. Qual informação pesa mais?
3. No simulado, por que trocar a senha de `svc_backup` é uma das primeiras ações?

<details markdown="1">
<summary>Respostas</summary>

1. Porque há notas altas demais e a maioria das vulnerabilidades nunca é explorada. O CVSS mede gravidade
   técnica, não a probabilidade de ataque.
2. O KEV: ele registra exploração **confirmada**. O EPSS é uma estimativa e serve para ordenar o que ainda não
   tem exploração confirmada.
3. Porque a conta foi roubada da memória do LSASS e está sendo usada para movimento lateral e para a ação de
   impacto. Enquanto a senha for válida, o atacante continua entrando em outras máquinas.

</details>

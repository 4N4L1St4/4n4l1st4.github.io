---
title: "Automação no N2: TheHive, Cortex e Shuffle com um caso de phishing"
icone: robot
date: 2026-12-10 18:50:00 -0300
categories: [Blue Team, N2]
tags: [blue team, soar, thehive, cortex, shuffle, automação, phishing]
description: "Gestão de casos com TheHive, enriquecimento com Cortex, fluxos no Shuffle, as plataformas comerciais, os princípios para automatizar sem causar estrago e um estudo de caso de phishing do e-mail reportado ao bloqueio."
image:
  path: /assets/img/posts/automacao-thehive-cortex-shuffle.webp
  alt: "Capa: Automação no N2: TheHive, Cortex e Shuffle com um caso de phishing"
---

No N1 você viu [o que é um SOAR e o que vale automatizar](/posts/soar-e-integracoes/). No N2 a pergunta muda para
**como montar** a automação de forma confiável. O conjunto open source mais comum é **TheHive** (gestão de casos)
com **Cortex** (análise e resposta) e **Shuffle** (orquestração de fluxos). As plataformas comerciais seguem a
mesma lógica.

## As peças

| Ferramenta | Papel | Exemplos de uso |
|---|---|---|
| **TheHive** | Gestão de alertas e casos: observáveis, tarefas, linha do tempo, TTPs | Todo alerta do SIEM vira alerta no TheHive; o analista promove a caso |
| **Cortex** | *Analyzers* (enriquecem observáveis) e *responders* (executam ações) | Consultar VirusTotal, AbuseIPDB e MISP; bloquear IP no firewall |
| **Shuffle** | Fluxos visuais que ligam qualquer API | Receber e-mail reportado, extrair URLs, abrir alerta, notificar |
| **MISP** | Inteligência: IOCs e correlação | Cortex consulta; casos alimentam o MISP de volta |

Comerciais com o mesmo papel: **Cortex XSOAR** (Palo Alto), **Splunk SOAR**, **IBM QRadar SOAR** (o antigo
Resilient), **Microsoft Sentinel** com *playbooks* em Logic Apps, **Tines** e **Torq**.

## Alertas, casos e observáveis no TheHive

- **Alerta:** chega de uma fonte (SIEM, e-mail, EDR) com observáveis. Alertas parecidos podem ser agrupados.
- **Caso:** criado quando o alerta merece investigação. Tem tarefas (de um modelo de caso), dono, severidade,
  TLP e PAP (*Permissible Actions Protocol*: o que pode ser feito com o indicador).
- **Observável:** IP, domínio, URL, hash, e-mail, arquivo. Cada um pode ser analisado pelo Cortex com um clique ou
  automaticamente, e marcado como IOC.

Criar um alerta pela API do TheHive 5 é simples. É assim que o SIEM ou um script entrega alertas:

```python
import os

import requests

THEHIVE = 'https://thehive.exemplo.local'
CHAVE = os.environ['THEHIVE_KEY']

alerta = {
    'type': 'siem',
    'source': 'wazuh',
    'sourceRef': 'wazuh-100245-20261211-0932',   # único por alerta: evita duplicar
    'title': 'Força bruta seguida de sucesso na VPN',
    'description': '25 falhas e 1 sucesso da mesma origem em 10 minutos.',
    'severity': 3,                                # 1 baixa, 2 média, 3 alta, 4 crítica
    'tlp': 2,
    'observables': [
        {'dataType': 'ip', 'data': '203.0.113.88', 'ioc': False},
        {'dataType': 'mail', 'data': 'joao.silva@empresa.exemplo'},
    ],
}

r = requests.post(f'{THEHIVE}/api/v1/alert', json=alerta,
                  headers={'Authorization': f'Bearer {CHAVE}'}, timeout=15)
r.raise_for_status()
print('alerta criado:', r.json()['_id'])
```

## Princípios para automatizar sem estrago

1. **Enriquecer é seguro; agir exige cuidado.** Automatize totalmente consultas e anotações. Para ações que
   bloqueiam ou desligam algo, comece com **aprovação humana** (um botão "aprovar" no chat ou no caso).
2. **Listas de proteção.** Nunca bloqueie automaticamente IPs internos, servidores críticos, contas VIP ou
   domínios da própria empresa e dos grandes provedores. Um playbook que bloqueia o próprio gateway derruba a
   empresa.
3. **Idempotência.** Rodar o fluxo duas vezes para o mesmo alerta não pode bloquear duas vezes nem abrir dois
   casos. Use identificadores únicos (como o `sourceRef`).
4. **Trate falhas.** APIs caem e chaves expiram. O fluxo deve registrar o erro e avisar alguém, em vez de parar em
   silêncio.
5. **Limites de API.** Serviços gratuitos limitam consultas por minuto. Use cache para indicadores já
   consultados.
6. **Segredos fora do código.** Chaves em cofre ou variáveis de ambiente, com o menor privilégio possível.
7. **Registre tudo o que a automação fez**, no próprio caso: o que consultou, o que decidiu, o que executou.

## Estudo de caso: phishing reportado

**Antes:** os usuários encaminhavam e-mails suspeitos para uma caixa do SOC. Um analista abria cada um, copiava
URLs e anexos para os serviços de reputação e respondia ao usuário. Com 60 a 80 relatos por dia, a fila atrasava
horas, e um phishing real que atingiu 30 pessoas só foi tratado no fim do dia.

**Fluxo automatizado (Shuffle + TheHive + Cortex):**

```text
1. Shuffle lê a caixa "phishing@" a cada 2 min
2. Extrai remetente, cabeçalhos, URLs, anexos (hash) → cria ALERTA no TheHive
3. Cortex analisa cada observável (VirusTotal, URLhaus, urlscan, MISP)
4. Decisão:
   ├─ tudo limpo e remetente conhecido  → fecha como "seguro", responde ao usuário
   ├─ indicador malicioso confirmado    → promove a CASO (SEV3) e:
   │     - busca o mesmo e-mail nas outras caixas (quantas pessoas receberam?)
   │     - pede APROVAÇÃO no chat para: remover os e-mails e bloquear URL/domínio no proxy
   │     - registra IOCs no MISP
   └─ inconclusivo                       → fila do analista, já com tudo enriquecido
5. Resposta automática ao usuário com o resultado e um agradecimento
```

**Resultado esperado:** o analista passa a olhar só os casos maliciosos e inconclusivos, já enriquecidos; o tempo
entre o relato e a remoção dos e-mails cai de horas para minutos; e todo usuário recebe retorno, o que aumenta os
relatos.

**Lições comuns nesse tipo de projeto:**

- Comece pelo enriquecimento e pela resposta ao usuário. Só automatize a remoção depois de semanas confiando nas
  decisões do fluxo.
- Serviços de reputação discordam. Defina antes quantas fontes e quais precisam concordar para "malicioso".
- Inclua na lista de proteção os domínios dos seus fornecedores de e-mail marketing, que costumam disparar falsos
  positivos.

## Métricas

- Tempo entre o alerta e o primeiro enriquecimento (deve ser segundos).
- **MTTR** (tempo médio até a resposta) antes e depois da automação.
- Porcentagem de alertas fechados automaticamente e taxa de erro desses fechamentos (amostragem semanal).
- Horas de analista economizadas por mês.

## Teste seu conhecimento

1. Que tipo de ação pode ser totalmente automatizada logo de início e qual deve começar com aprovação humana?
2. O que é idempotência em um playbook e como garanti-la?
3. Por que manter uma lista de proteção no fluxo de bloqueio?

<details markdown="1">
<summary>Respostas</summary>

1. Enriquecimento, anotação e notificação podem ser automáticos. Ações que bloqueiam, removem ou desligam algo
   devem começar com aprovação humana até o fluxo provar que decide bem.
2. É a garantia de que executar o fluxo de novo para o mesmo evento não repete o efeito (dois casos, dois
   bloqueios). Usa-se um identificador único do evento e uma checagem de "já processado".
3. Para impedir que a automação bloqueie algo essencial (IPs internos, servidores críticos, domínios da empresa
   ou de provedores grandes) por causa de um falso positivo, o que poderia parar o negócio.

</details>

---
title: "Emulação de adversários: planos do CTID e operações automatizadas com MITRE Caldera"
icone: chess-knight
date: 2026-12-11 10:20:00 -0300
categories: [Purple Team, N3]
tags: [purple team, emulação de adversários, caldera, ctid, mitre att&ck, cti]
description: "Como passar de técnicas soltas para a cadeia de um adversário real: escolher o grupo pela CTI, usar planos de emulação prontos do Center for Threat-Informed Defense, executar operações no Caldera e analisar a cobertura da cadeia inteira."
image:
  path: /assets/img/posts/emulacao-de-adversarios-caldera.webp
  alt: "Capa: Emulação de adversários: planos do CTID e operações automatizadas com MITRE Caldera"
---

Testes atômicos verificam técnicas isoladas. Mas atacantes encadeiam técnicas, e a detecção mais valiosa muitas
vezes está na **sequência**. A **emulação de adversários** reproduz, em ordem, o comportamento de um grupo real
documentado, para responder: **se esse grupo nos atacasse, em que ponto o pegaríamos?**

## Escolhendo o adversário

A escolha vem da CTI, não da fama do grupo:

1. Use o perfil de ameaça (aula de [produtos de inteligência](/posts/produtos-de-inteligencia/)) para listar os
   grupos que miram o seu setor e região.
2. Prefira grupos com **comportamento bem documentado** (relatórios detalhados, técnicas no ATT&CK).
3. Considere também "tipos" de adversário: um operador de ransomware genérico pode ser mais relevante que um APT
   específico.

## Planos de emulação prontos

O **Center for Threat-Informed Defense** (CTID, ligado ao MITRE) publica a *Adversary Emulation Library*: planos
completos, baseados em relatórios públicos, para grupos como FIN6, FIN7, APT29, menuPass, Sandworm, Turla e
operadores de ransomware, entre outros. Cada plano traz:

- a **inteligência** que o fundamenta, com referências;
- a **sequência** de passos por fase, com técnicas ATT&CK;
- **procedimentos** detalhados e, em alguns, ferramentas e infraestrutura para reproduzir;
- orientações de **detecção**.

Também há os planos **micro** (*Micro Emulation Plans*), cadeias curtas de comportamento comum a muitos grupos (por
exemplo, acesso a credenciais via LSASS seguido de movimento lateral), mais fáceis de executar com frequência.

> Mesmo com o plano pronto, adapte: substitua ferramentas que não fazem sentido no seu ambiente e retire do plano
> o que estiver fora das [regras de engajamento](/posts/escopo-e-regras-de-engajamento/).
{: .prompt-info }

## MITRE Caldera

O **Caldera** é uma plataforma aberta do MITRE que automatiza a emulação:

| Conceito | O que é |
|---|---|
| **Agente** | Programa instalado nos hosts de teste que recebe instruções do servidor (o padrão é o *Sandcat*) |
| **Habilidade** (*ability*) | Implementação de uma técnica ATT&CK (comando para cada plataforma) |
| **Adversário** | Perfil: uma sequência de habilidades |
| **Operação** | Execução de um adversário contra um grupo de agentes, com registro de tudo |
| **Plugins** | Extensões: Atomic (importa o Atomic Red Team), Stockpile (habilidades padrão), relatórios, emulação de planos |

Instalação no laboratório (veja a documentação do projeto para a versão atual):

```bash
git clone https://github.com/mitre/caldera.git --recursive
cd caldera
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt
python3 server.py --insecure --build     # modo de laboratório; interface em http://localhost:8888
```

> O modo `--insecure` usa credenciais padrão e serve só para laboratório isolado. O servidor do Caldera controla
> todos os agentes: exposto ou mal protegido, ele é literalmente um servidor de comando e controle.
{: .prompt-danger }

### Fluxo de uma operação

1. Instale agentes nas máquinas de teste (a interface gera o comando de instalação).
2. Monte o adversário: importe as habilidades do plano escolhido ou do Atomic.
3. Crie a operação: escolha o adversário, o grupo de agentes e o modo (automático ou manual, passo a passo).
4. Execute com o SOC observando. No modo manual, faça uma pausa a cada passo para conferir a detecção.
5. Exporte o relatório da operação (comandos, horários, resultados) e a camada do ATT&CK Navigator.

## Analisando a cadeia

Além do resultado por técnica, olhe a **sequência**:

- **Primeiro ponto de detecção:** em que fase o SOC teria percebido? Quanto mais cedo, menor o estrago.
- **Detecções que correlacionam passos:** existe uma regra que liga, por exemplo, descoberta + acesso a credenciais
  no mesmo host? (Alertas baseados em risco funcionam muito bem aqui.)
- **Pontos de corte:** em que passo um controle preventivo interromperia a cadeia inteira?
- **Tempo de resposta:** se o SOC estivesse atuando de verdade, conseguiria conter antes da fase de impacto?

## Emulação com frequência

Uma emulação completa por semestre, focada no adversário mais relevante, e micro emulações mensais é um ritmo
realista para muitos times. Os resultados alimentam as [métricas de cobertura](/posts/metricas-de-cobertura/).

## Teste seu conhecimento

1. Qual a vantagem da emulação de adversários em relação a testes atômicos isolados?
2. De onde deve vir a escolha do adversário a ser emulado?
3. Por que o servidor do Caldera exige tanto cuidado?

<details markdown="1">
<summary>Respostas</summary>

1. Ela testa a cadeia completa, na ordem real, mostrando em que fase a defesa detecta o ataque e se as regras que
   correlacionam passos funcionam.
2. Da CTI: o perfil de ameaça com os grupos e tipos de adversário que miram o setor e a região da empresa.
3. Porque ele controla os agentes e executa comandos nos hosts: na prática é um servidor de comando e controle. Se
   for exposto ou comprometido, vira uma ferramenta de ataque contra a própria empresa.

</details>

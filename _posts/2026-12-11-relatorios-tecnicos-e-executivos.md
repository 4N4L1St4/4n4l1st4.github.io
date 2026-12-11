---
title: "Relatórios de incidente: o técnico, o executivo e como escrever cada um"
icone: file-signature
date: 2026-12-10 19:00:00 -0300
categories: [Blue Team, N2]
tags: [blue team, relatório, resposta a incidentes, comunicação, métricas]
description: "Os dois públicos de um relatório de incidente, a estrutura de cada versão, como separar fato de avaliação, a linguagem de probabilidade, as métricas que importam e exemplos de frases reescritas."
image:
  path: /assets/img/posts/relatorios-tecnicos-e-executivos.webp
  alt: "Capa: Relatórios de incidente: o técnico, o executivo e como escrever cada um"
---

Uma investigação excelente com um relatório ruim vale pouco: a gestão não entende o risco, a infraestrutura não
sabe o que corrigir e, seis meses depois, ninguém lembra o que aconteceu. O relatório é a parte da resposta a
incidentes que **dura**. No N2 você vai escrever dois: um técnico, para quem vai agir, e um executivo, para quem
vai decidir.

## Dois públicos, dois documentos

| | Relatório técnico | Relatório executivo |
|---|---|---|
| Leitor | SOC, infraestrutura, desenvolvimento, auditoria | Diretoria, jurídico, comitê de risco |
| Pergunta | O que aconteceu, como, e o que corrigir? | Qual o impacto, estamos seguros, o que precisamos decidir? |
| Tamanho | Quantas páginas forem necessárias, com anexos | Uma página (no máximo duas) |
| Linguagem | Técnica e precisa | Sem jargão; termos técnicos só se explicados |
| Detalhe | Linha do tempo completa, evidências, IOCs | Só o que muda decisões |

## Estrutura do relatório técnico

1. **Sumário** (um parágrafo): o que aconteceu, impacto, situação atual.
2. **Escopo e fontes:** o que foi analisado e o que **não** foi (máquinas sem log, períodos sem retenção).
3. **Linha do tempo** em UTC, com a fonte de cada evento.
4. **Achados**, cada um com a evidência que o sustenta.
5. **Causa raiz e vetor de entrada.**
6. **Técnicas ATT&CK** e, se útil, a camada do Navigator (veja
   [táticas na prática](/posts/taticas-mitre-na-pratica/)).
7. **Indicadores** (defangados) para bloqueio e caça.
8. **Ações executadas** na contenção, erradicação e recuperação.
9. **Recomendações** com **dono e prazo**.
10. **Anexos:** consultas usadas, hashes das evidências, registros da cadeia de custódia.

### Exemplo de achado bem escrito

> **Achado 3 - Credenciais extraídas da memória do LSASS em SRV-APP02**
> Em 09/12/2026 às 02:14 UTC, o processo `C:\ProgramData\svc\upd.exe` abriu o `lsass.exe` com acesso `0x1010`
> (Sysmon 10, evento anexo E-07). Às 02:16, a conta `svc_backup` fez logon tipo 3 em SRV-FS01 a partir de
> SRV-APP02 (4624, anexo E-08), conta que nunca havia se autenticado nesse servidor nos 90 dias anteriores.
> **Avaliação:** é muito provável que a senha de `svc_backup` tenha sido obtida a partir da memória do LSASS e
> usada para o movimento lateral.

Repare: fato com horário e fonte, depois a avaliação, separada e com grau de certeza.

## Estrutura do relatório executivo

```text
INCIDENTE 2026-034 - Resumo executivo - 12/12/2026 - Confidencial

O que aconteceu
Um atacante entrou pela VPN com a senha de um funcionário obtida em um vazamento externo e
acessou dois servidores do sistema de pedidos entre 08 e 09/12.

Impacto
- Sistema de pedidos indisponível por 3 h em 09/12 para contenção.
- Não há evidência de acesso a dados de clientes. A análise cobriu 100% dos registros disponíveis.

Situação atual
Incidente contido em 09/12 às 15:45. Monitoramento reforçado por 30 dias.

O que já foi feito
Contas afetadas redefinidas, servidores reconstruídos, acessos bloqueados.

Decisões necessárias
1. Aprovar MFA obrigatório na VPN para todos os usuários até 31/01 (custo: licenças já existentes).
2. Aprovar a retenção de logs de 30 para 180 dias (custo estimado: R$ X/mês), para que investigações
   futuras não tenham lacunas como esta.
```

Sem números de evento, sem nomes de ferramenta. A diretoria precisa entender o risco e o que aprovar.

## Fato, avaliação e probabilidade

O erro mais comum é apresentar suposições como fatos. Separe sempre:

- **Fato:** "o arquivo foi criado às 02:13", "a conta fez logon em SRV-FS01".
- **Avaliação:** "é provável que o atacante tenha usado a conta para...".

E use uma escala fixa de probabilidade, definida no time, para que "provável" signifique a mesma coisa em todo
relatório:

| Expressão | Probabilidade aproximada |
|---|---|
| Quase certo | 95% ou mais |
| Muito provável | 80% a 95% |
| Provável | 55% a 80% |
| Possível (chance equilibrada) | 45% a 55% |
| Improvável | 20% a 45% |
| Muito improvável | 5% a 20% |

## Métricas que entram no relatório

| Métrica | Definição | Para que serve |
|---|---|---|
| **Dwell time** | Do primeiro acesso do atacante à detecção | Mostra há quanto tempo ele estava dentro |
| **MTTD** | Tempo médio até detectar | Eficiência da detecção |
| **MTTC** | Tempo até conter | Eficiência da resposta inicial |
| **MTTR** | Tempo até recuperar | Impacto na operação |

No relatório de um incidente, apresente os tempos **daquele caso** e compare com a média do time.

## Reescrevendo frases

| Antes | Depois |
|---|---|
| "Foi identificado um possível comprometimento." | "Confirmamos que a estação WS-0142 executou um malware às 09:41 de 10/12." |
| "O atacante pode ter roubado dados." | "Não encontramos evidência de saída de dados. A análise cobriu proxy e firewall; não havia log de DNS do período." |
| "Recomenda-se melhorar a segurança." | "Ativar MFA na VPN (responsável: Infraestrutura, prazo: 31/01)." |
| "Diversos IOCs foram encontrados." | "Três indicadores (tabela 4) foram bloqueados no proxy e no firewall em 10/12 às 10:20." |

Dicas finais: escreva a linha do tempo **durante** o incidente, não depois; peça a alguém de fora do caso para ler
o executivo antes de enviar; e versione o relatório (v1, v2), porque descobertas posteriores mudam conclusões.

## Teste seu conhecimento

1. Qual a principal diferença de objetivo entre o relatório técnico e o executivo?
2. Por que o escopo deve dizer também o que **não** foi analisado?
3. Reescreva: "Recomenda-se revisar as permissões."

<details markdown="1">
<summary>Respostas</summary>

1. O técnico explica o que aconteceu e o que corrigir, para quem vai agir. O executivo explica impacto, situação e
   decisões necessárias, para quem vai decidir.
2. Porque conclusões como "não houve exfiltração" só valem para o que foi analisado. Declarar as lacunas evita
   falsa segurança e justifica melhorias (por exemplo, mais retenção de log).
3. Exemplo: "Remover a conta `svc_backup` do grupo Domain Admins e conceder só o acesso de leitura de que ela
   precisa nos servidores de arquivos (responsável: equipe de AD, prazo: 20/12)."

</details>

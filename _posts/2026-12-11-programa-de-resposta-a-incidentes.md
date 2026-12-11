---
title: "Programa de resposta a incidentes: plano, autoridade de decisão e playbook para incidente grave"
icone: sitemap
date: 2026-12-10 19:40:00 -0300
categories: [Blue Team, N3]
tags: [blue team, resposta a incidentes, nist, plano de resposta, ransomware, governança]
description: "O que precisa existir antes do incidente grave: plano de resposta, quem pode decidir o quê, contratos e seguros, comunicação fora da rede, e um playbook de ransomware com pontos de decisão."
image:
  path: /assets/img/posts/programa-de-resposta-a-incidentes.webp
  alt: "Capa: Programa de resposta a incidentes: plano, autoridade de decisão e playbook para incidente grave"
---

Nos níveis anteriores você aprendeu o [ciclo de resposta](/posts/resposta-a-incidentes/) e a
[conduzir um incidente](/posts/conduzindo-um-incidente/). No N3 a pergunta é outra: **a organização está pronta
para o pior dia?** Quando um ransomware para a empresa às 3 da manhã de um sábado, não há tempo para descobrir
quem pode desligar o ERP, qual o telefone da empresa de forense ou se o seguro cobre. Tudo isso é preparado
antes, e é responsabilidade de quem lidera a resposta.

## NIST 800-61 rev. 3 e os modelos de fluxo

A revisão 3 do NIST SP 800-61 (2025) deixou de apresentar a resposta como um ciclo isolado e passou a
encaixá-la nas funções do **NIST CSF 2.0**: Governar, Identificar, Proteger, Detectar, Responder e Recuperar. A
mensagem é que a resposta começa muito antes do alerta (governança, inventário, proteção) e termina depois da
recuperação (melhoria).

Outros modelos ainda aparecem bastante:

| Modelo | Fases |
|---|---|
| NIST 800-61 rev. 2 | Preparação → Detecção e análise → Contenção, erradicação e recuperação → Pós-incidente |
| SANS (PICERL) | Preparação → Identificação → Contenção → Erradicação → Recuperação → Lições aprendidas |
| NIST 800-61 rev. 3 | Atividades de resposta distribuídas pelas funções do CSF 2.0 |

O modelo importa menos que a disciplina: todos dizem "prepare-se, detecte, contenha, recupere, aprenda".

## O plano de resposta a incidentes

Um documento curto, aprovado pela diretoria, que responde:

| Item | Exemplo de conteúdo |
|---|---|
| **Escopo e definições** | O que é incidente, o que é evento; classificação de severidade |
| **Papéis** | Coordenador, líder técnico, comunicação, jurídico, DPO, donos de sistemas, com titular e suplente |
| **Autoridade de decisão** | Quem pode isolar redes, desligar sistemas críticos, acionar terceiros, falar com a imprensa |
| **Escalonamento** | Quando chamar o CISO, a diretoria, o comitê de crise |
| **Contatos** | Lista impressa e fora da rede: equipe, fornecedores, forense, seguradora, advogados, autoridades |
| **Comunicação** | Canal alternativo se e-mail e chat estiverem comprometidos |
| **Obrigações legais** | ANPD e titulares (LGPD), reguladores do setor, contratos com clientes |
| **Evidências** | Quem coleta, onde guarda, cadeia de custódia |
| **Revisão** | Testado em exercício pelo menos uma vez por ano; atualizado a cada incidente grave |

### Autoridade de decisão

O ponto que mais trava incidentes reais é ninguém poder decidir. Defina por escrito, por exemplo:

| Decisão | Quem decide | Quem precisa ser informado |
|---|---|---|
| Isolar uma estação ou servidor comum | Analista de plantão | Coordenador |
| Isolar segmento de rede ou servidor crítico | Coordenador do incidente | Dono do sistema, CISO |
| Desligar sistema que para a operação | CISO | Diretoria |
| Acionar empresa de resposta externa | CISO | Financeiro, jurídico |
| Comunicar ANPD, clientes ou imprensa | Diretoria, com jurídico e DPO | Comitê de crise |
| Negociar ou pagar resgate | Diretoria e conselho, com jurídico | Seguradora, autoridades |

## O que contratar e combinar antes

- **Retentor de resposta a incidentes** (*IR retainer*): contrato com uma empresa especializada, com horas
  pré-pagas e tempo de resposta garantido. Negociar no meio da crise custa caro e demora.
- **Seguro cibernético:** leia as condições. Muitas apólices exigem usar empresas credenciadas e avisar a
  seguradora em prazo curto, sob pena de perder a cobertura.
- **Jurídico especializado** para orientar sobre notificação, preservação de provas e contato com autoridades.
- **Backups imutáveis ou offline**, testados com restauração real, com tempo de recuperação conhecido.
- **Acesso de emergência:** contas de "quebra de vidro" para quando o AD estiver comprometido, guardadas fora do
  ambiente.

## Playbook de incidente grave: ransomware

O playbook de incidente grave é diferente do playbook de um alerta. Ele organiza frentes paralelas e, principalmente,
**pontos de decisão**.

**Primeira hora**

1. Ativar o plano: coordenador, sala de crise, canal fora da rede.
2. Conter a propagação: isolar segmentos afetados, bloquear SMB entre estações, desabilitar contas privilegiadas
   suspeitas, proteger os backups (desconectar se preciso).
3. Preservar evidência: memória das máquinas-chave antes de desligar, nota de resgate, amostras.
4. Acionar retentor, seguradora e jurídico.

> **Ponto de decisão 1:** desligar a rede inteira ou só os segmentos afetados? Depende de saber se a cifragem
> ainda está se espalhando e de quanto a operação aguenta parada.
{: .prompt-warning }

**Primeiras 24 horas**

5. Escopo: vetor de entrada, máquinas afetadas, contas comprometidas, **houve exfiltração?** (a maioria dos grupos
   rouba dados antes de cifrar para fazer dupla extorsão).
6. Avaliar o estado dos backups e do AD.
7. Comunicação inicial: funcionários, clientes estratégicos, e avaliação do prazo de notificação à ANPD.

> **Ponto de decisão 2:** recuperar do backup ou reconstruir? Se o AD foi comprometido, restaurar um controlador
> de domínio de backup pode trazer a persistência do atacante de volta.
{: .prompt-warning }

**Recuperação**

8. Ordem de restauração definida pelo negócio (o que é crítico primeiro), em rede limpa e segmentada.
9. Troca de todas as credenciais privilegiadas, inclusive `krbtgt` duas vezes.
10. Monitoramento reforçado por semanas: o atacante tenta voltar.

> **Ponto de decisão 3:** pagar o resgate? É uma decisão de negócio, jurídica e ética, nunca técnica. Pagar não
> garante a chave nem a exclusão dos dados, financia o crime e pode ter restrições legais. O papel do time
> técnico é dar os fatos: estado dos backups, tempo de recuperação, dados exfiltrados.
{: .prompt-danger }

**Depois**

11. Relatório técnico e executivo; reunião de lições aprendidas; plano de melhorias com dono e prazo.

## Medindo a prontidão

- Último exercício do plano e o que ele revelou.
- Tempo de restauração **testado** dos sistemas críticos.
- Porcentagem de contas privilegiadas com MFA resistente a phishing.
- Existência e validade do retentor e do seguro.
- Contatos de emergência conferidos no último trimestre.

## Teste seu conhecimento

1. Por que a autoridade de decisão precisa estar escrita no plano?
2. Por que restaurar um controlador de domínio do backup pode ser perigoso depois de um ransomware?
3. Qual o papel do time técnico na decisão de pagar um resgate?

<details markdown="1">
<summary>Respostas</summary>

1. Porque no incidente não há tempo para descobrir quem pode desligar um sistema crítico ou acionar terceiros.
   Sem isso, decisões urgentes esperam horas e o dano aumenta.
2. Porque o backup pode conter a persistência do atacante (contas, GPOs, tarefas) ou ter sido feito depois do
   comprometimento. É preciso analisar e, muitas vezes, reconstruir.
3. Fornecer fatos para a decisão: estado e tempo de restauração dos backups, escopo, se houve exfiltração. A
   decisão é da diretoria, com apoio jurídico.

</details>

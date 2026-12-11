---
title: "Fechamento do Blue Team: simulado final, portfólio e próximos passos"
icone: flag-checkered
date: 2026-12-10 23:00:00 -0300
categories: [Blue Team, N3]
tags: [blue team, simulado, portfólio, carreira, projeto final]
description: "O simulado que encerra o Blue Team (incidente, forense, relatório e defesa diante da diretoria), como transformar tudo o que você produziu na trilha em um portfólio público sem expor dados de ninguém, e como escolher a próxima especialização."
image:
  path: /assets/img/posts/simulado-final-e-portfolio-n3.webp
  alt: "Capa: Fechamento do Blue Team: simulado final, portfólio e próximos passos"
---

Esta é a última aula do Blue Team. Ela junta tudo em um **simulado final** e depois ajuda a transformar o que você
produziu ao longo da trilha (relatórios, regras, scripts, playbooks) em um **portfólio** que mostra, de forma
concreta, o que você sabe fazer.

## Parte 1: simulado final

Reserve um dia inteiro. Use o laboratório montado nas aulas anteriores ou um desafio público de DFIR (Blue Team
Labs Online, CyberDefenders, os casos do The DFIR Report reproduzidos em laboratório).

### Cenário

Sexta-feira, 17h40. O EDR alerta `rundll32.exe` sem argumentos fazendo conexões de rede a partir de um servidor de
aplicação. Às 18h05 um segundo alerta: acesso à memória do LSASS no mesmo servidor. O plantão é seu.

### Entregas e tempo sugerido

| Etapa | Tempo | Entrega | Aulas de apoio |
|---|---|---|---|
| Triagem e contenção | 1 h | Decisão de isolamento justificada, contas afetadas desativadas | [Conduzindo um incidente](/posts/conduzindo-um-incidente/) |
| Coleta | 1 h | Memória e triagem de disco com cadeia de custódia | [KAPE e Velociraptor](/posts/coleta-de-evidencias-kape-velociraptor/) |
| Análise | 3 h | Linha do tempo com técnicas ATT&CK, vetor de entrada, alcance | [Caso forense completo](/posts/caso-forense-completo/), [memória avançada](/posts/memoria-avancada-injecao-rootkits/) |
| Inteligência | 1 h | IOCs enriquecidos, hipótese de grupo com nível de confiança | [Análise de inteligência](/posts/analise-de-inteligencia-e-atribuicao/) |
| Detecção | 1 h | Duas regras novas e uma caçada em toda a base | [Sigma](/posts/sigma/), [huntbook](/posts/huntbook-repositorio-de-hunting/) |
| Relatórios | 1 h | Relatório técnico e resumo executivo de uma página | [Relatórios](/posts/relatorios-tecnicos-e-executivos/) |
| Defesa executiva | 15 min | Apresentação para a "diretoria" (um colega fazendo o papel) | [Comunicação](/posts/comunicacao-com-partes-interessadas/) |

### Critérios de avaliação

- A contenção foi proporcional e não destruiu evidência?
- A linha do tempo tem fontes para cada evento e separa fato de hipótese?
- O alcance foi verificado em toda a empresa, não só no servidor inicial?
- As regras novas foram testadas (positivo e negativo)?
- O resumo executivo responde "o que aconteceu, qual o impacto, o que fizemos, o que precisamos decidir"?
- Na defesa executiva, você respondeu às perguntas sem jargão e sem prometer o que não sabe?

Depois do simulado, faça uma **revisão pós-incidente** com você mesmo: o que demorou mais, que conhecimento faltou,
que ferramenta você não dominava. Isso define o que estudar em seguida.

## Parte 2: portfólio

Recrutadores e gestores técnicos querem ver **trabalho**, não só certificados. Um portfólio bem feito mostra
raciocínio, organização e escrita.

### O que incluir

| Peça | Exemplo |
|---|---|
| Relatórios de casos de laboratório | Análise de um desafio público, com linha do tempo e lições |
| Regras de detecção testadas | Repositório com regras Sigma, casos de teste e documentação |
| Huntbook | Hipóteses de caçada com consultas para mais de um SIEM |
| Scripts | Automação de enriquecimento, coleta ou lista de bloqueio, com testes e README |
| Análise de malware | Documentação técnica de uma amostra pública, com regra YARA |
| Laboratório | Diagrama e instruções do seu ambiente de estudos |
| Escrita | Artigos de blog explicando um tema |

### Onde publicar

- **GitHub:** código, regras e relatórios em Markdown. Um README na página do perfil apresentando você e os
  projetos principais.
- **Blog:** artigos e estudos de caso (como este blog).
- **LinkedIn:** resumo de cada projeto com link, em vez de só compartilhar o certificado.
- **PDF de uma página:** para enviar junto com o currículo, com links para as três melhores peças.

> **Nunca** publique dados do trabalho: nomes de empresas e clientes, IPs, nomes de máquinas e usuários, regras
> internas, trechos de logs reais. Use laboratório e dados públicos, ou anonimize completamente. Um portfólio que
> vaza dados do empregador atual é o oposto de uma boa recomendação.
{: .prompt-danger }

### Qualidade antes de quantidade

Três peças bem documentadas valem mais que trinta repositórios vazios. Para cada peça, responda no README:
**qual problema resolve, como foi feito, como testar, o que aprendi**.

## Parte 3: próximos passos

Com o Blue Team completo, há caminhos de especialização naturais:

| Caminho | Para quem gosta de | Próximo estudo |
|---|---|---|
| **Purple Team** | Testar se a defesa funciona, reproduzir ataques conhecidos e fechar o ciclo de vulnerabilidades | A próxima trilha deste blog: [o que é Purple Team](/posts/o-que-e-purple-team/) |
| **Engenharia de detecção** | Escrever e medir regras, dados e pipelines | Detection as code, ciência de dados aplicada |
| **DFIR** | Investigação profunda e forense | Forense de nuvem, macOS e Linux, certificações de forense |
| **CTI** | Pesquisa, análise e escrita | Análise estruturada, idiomas, geopolítica |
| **Segurança em nuvem** | Arquitetura e automação | Certificações de segurança dos provedores |
| **Gestão** | Pessoas, processos e estratégia | Gestão de riscos, frameworks, comunicação executiva |

Não existe caminho certo: escolha pelo que você faz com mais vontade, e mantenha a base de Blue Team atualizada.

## Teste seu conhecimento

1. Que pergunta o resumo executivo do simulado precisa responder?
2. Por que três peças bem documentadas valem mais que muitos repositórios?
3. Qual o risco mais sério ao montar um portfólio de segurança?

<details markdown="1">
<summary>Respostas</summary>

1. O que aconteceu, qual o impacto, o que foi feito e o que a diretoria precisa decidir.
2. Porque mostram raciocínio, organização e escrita, que é o que o avaliador quer ver. Repositórios vazios ou sem
   explicação não mostram nada disso.
3. Expor dados do trabalho (empresa, clientes, IPs, logs, regras internas). Use apenas laboratório e dados públicos,
   ou anonimize completamente.

</details>

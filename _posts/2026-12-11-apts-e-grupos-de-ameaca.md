---
title: "APTs e grupos de ameaça: quem são, como os nomes funcionam e como usar os perfis na defesa"
icone: user-secret
date: 2026-12-10 21:10:00 -0300
categories: [Blue Team, N3]
tags: [blue team, cti, apt, grupos de ameaça, mitre att&ck, ransomware]
description: "O que torna um grupo uma APT, a confusão de nomes entre fornecedores, perfis resumidos de grupos estatais e criminosos relevantes, e um método para transformar o perfil dos grupos que ameaçam o seu setor em prioridades de detecção."
image:
  path: /assets/img/posts/apts-e-grupos-de-ameaca.webp
  alt: "Capa: APTs e grupos de ameaça: quem são, como os nomes funcionam e como usar os perfis na defesa"
---

**APT** (*Advanced Persistent Threat*) nasceu para descrever grupos ligados a Estados que fazem espionagem por
anos dentro das redes das vítimas. Hoje o termo se ampliou: grupos criminosos de ransomware e extorsão têm
organização, ferramentas e persistência comparáveis. Para o Blue Team N3, conhecer esses grupos não é curiosidade:
é a forma de decidir **quais técnicas detectar primeiro**.

## O que caracteriza uma APT

- **Avançada:** combina ferramentas próprias, exploits (às vezes inéditos) e muito uso de ferramentas legítimas.
- **Persistente:** tem objetivo de longo prazo e volta quando é expulsa.
- **Ameaça:** tem recursos, organização e motivação (espionagem, sabotagem, dinheiro).

| Motivação | Exemplos de objetivo |
|---|---|
| Espionagem | Documentos governamentais, propriedade intelectual, comunicações |
| Sabotagem e pré-posicionamento | Infraestrutura crítica (energia, água, telecomunicações) |
| Financeira | Ransomware, extorsão por vazamento, roubo de criptomoedas, fraude bancária |
| Hacktivismo | Vazamentos e indisponibilidade com motivação política |

## A confusão dos nomes

Cada fornecedor dá o próprio nome ao mesmo grupo, porque cada um vê uma parte diferente da atividade. A Microsoft
usa famílias de "clima" que indicam a origem: **Blizzard** (Rússia), **Typhoon** (China), **Sleet** (Coreia do
Norte), **Sandstorm** (Irã), **Tempest** (criminosos com motivação financeira) e **Storm-####** (grupos ainda em
análise). A página de cada grupo no [MITRE ATT&CK](https://attack.mitre.org/groups/) lista os nomes associados.

| Nome comum | Outros nomes | Atribuição pública | Destaques |
|---|---|---|---|
| **APT28** | Fancy Bear, Forest Blizzard | Inteligência militar russa (GRU) | Espionagem política e militar, phishing de credenciais, exploração de roteadores e de e-mail |
| **APT29** | Cozy Bear, Midnight Blizzard | Serviço de inteligência externa russo (SVR) | SolarWinds; ataques de identidade e nuvem, *password spraying*, abuso de aplicativos OAuth |
| **Sandworm** | Seashell Blizzard | GRU | Ataques à rede elétrica da Ucrânia, NotPetya, Olympic Destroyer |
| **Lazarus** | Diamond Sleet e outros subgrupos | Coreia do Norte | Sony (2014), WannaCry, grandes roubos de criptomoedas, falsas vagas de emprego |
| **APT41** | Brass Typhoon | China | Espionagem e crimes financeiros ao mesmo tempo, ataques à cadeia de suprimentos |
| **Volt Typhoon** | — | China | Pré-posicionamento em infraestrutura crítica, quase só com ferramentas nativas (*living off the land*) e roteadores domésticos comprometidos |
| **Scattered Spider** | Octo Tempest | Criminoso | Engenharia social contra o suporte técnico para trocar MFA; extorsão e ransomware |
| **Grupos de ransomware como serviço** | LockBit, ALPHV/BlackCat, Akira e outros | Criminoso | Afiliados com técnicas variadas; extorsão dupla; marcas que surgem e somem |

> Atribuições a Estados vêm de governos e grandes fornecedores com acesso a dados que a sua empresa não tem. Use
> essas atribuições como contexto, não como algo que o seu SOC confirma (veja
> [análise e atribuição](/posts/analise-de-inteligencia-e-atribuicao/)).
{: .prompt-info }

## O cenário brasileiro

Para a maioria das empresas brasileiras, a ameaça mais provável não é espionagem estatal, e sim **crime
financeiro**:

- **ransomware e extorsão**, com afiliados de grupos internacionais atingindo empresas e órgãos públicos do país;
- **trojans bancários** desenvolvidos na América Latina, distribuídos por phishing em português com temas como
  nota fiscal, boleto e intimação;
- **infostealers** que roubam senhas e cookies de navegadores, vendidos em mercados e depois usados para acesso
  inicial;
- **fraudes por e-mail corporativo** (BEC) e golpes com PIX e boletos adulterados.

Fontes nacionais como o CERT.br, o CAIS da RNP e relatórios de fornecedores com operação no Brasil ajudam a
entender o que está ativo no país.

## Do perfil do grupo às prioridades de detecção

O método abaixo transforma inteligência em um plano concreto:

1. **Defina os grupos relevantes** para o seu setor e região, com base em relatórios, ISACs e no histórico de
   incidentes (tipicamente de 3 a 8 grupos, incluindo os criminosos genéricos).
2. **Exporte as técnicas** de cada grupo. No ATT&CK Navigator, a opção de selecionar por grupo marca as técnicas
   documentadas de cada um; salve uma camada por grupo.
3. **Some as camadas** (*Layer by operation*): as técnicas usadas por mais grupos ganham pontuação maior.
4. **Sobreponha a sua cobertura** (a camada gerada das tags das regras, aula de [Sigma](/posts/sigma/)).
5. **Priorize** as técnicas com pontuação alta e sem detecção. Para cada uma, crie hipótese de hunting e, depois,
   regra testada.
6. **Repita a cada trimestre**: grupos mudam de técnica, e a sua cobertura também muda.

Exemplo de resultado: as técnicas mais compartilhadas pelos grupos escolhidos costumam incluir phishing
(T1566), PowerShell (T1059.001), contas válidas (T1078), roubo de credenciais do LSASS (T1003.001), tarefas
agendadas (T1053.005), ferramentas de acesso remoto (T1219), exfiltração para nuvem (T1567) e cifragem para
impacto (T1486). Se a sua cobertura não tem boas regras para essas, comece por elas.

## Emulação de adversário

Com o perfil em mãos, o passo seguinte é **testar** se a defesa vê o grupo. Planos de emulação públicos, como os
do **Center for Threat-Informed Defense** do MITRE e os do **Atomic Red Team** organizados por técnica, reproduzem
a sequência de um grupo em laboratório. Esse é o assunto dos exercícios de Purple Team, mais adiante na trilha.

## Teste seu conhecimento

1. Por que diferentes fornecedores dão nomes diferentes ao mesmo grupo?
2. Para uma empresa média brasileira, que tipo de ameaça costuma ser mais provável?
3. Como transformar perfis de grupos em uma lista de regras a criar?

<details markdown="1">
<summary>Respostas</summary>

1. Porque cada um observa partes diferentes da atividade, agrupa os casos com critérios próprios e só mais tarde
   (às vezes nunca) consegue confirmar que se trata do mesmo grupo.
2. Crime financeiro: ransomware e extorsão, trojans bancários, infostealers e fraudes por e-mail, mais do que
   espionagem estatal.
3. Marcando no ATT&CK Navigator as técnicas dos grupos relevantes, somando as camadas para achar as técnicas mais
   compartilhadas, sobrepondo a cobertura atual e priorizando as técnicas comuns sem detecção.

</details>

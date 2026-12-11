---
title: "Incidentes históricos: o que WannaCry, NotPetya, SolarWinds, Uber e Colonial ensinam"
icone: clock-rotate-left
date: 2026-12-10 19:50:00 -0300
categories: [Blue Team, N3]
tags: [blue team, estudo de caso, ransomware, supply chain, lições aprendidas]
description: "Sete incidentes que mudaram a segurança, contados pelo lado da defesa: vetor, o que falhou, o que funcionou e a lição que continua valendo, além de onde ler relatórios de casos reais."
image:
  path: /assets/img/posts/incidentes-historicos.webp
  alt: "Capa: Incidentes históricos: o que WannaCry, NotPetya, SolarWinds, Uber e Colonial ensinam"
---

Quem defende aprende com os próprios incidentes e, mais barato, com os dos outros. Os casos abaixo viraram
referência porque cada um expôs uma falha que existia em milhares de empresas. Para cada um, a pergunta é a mesma:
**isso aconteceria aqui, e nós veríamos?**

## WannaCry (2017): o patch que ninguém aplicou

- **O que aconteceu:** em maio de 2017, um ransomware com comportamento de *worm* se espalhou sozinho por redes do
  mundo inteiro, atingindo centenas de milhares de computadores, inclusive hospitais do sistema de saúde
  britânico.
- **Vetor:** o exploit EternalBlue, contra o SMBv1 do Windows. A Microsoft tinha publicado a correção (MS17-010)
  dois meses antes.
- **O que parou o ataque:** um pesquisador registrou um domínio que o malware consultava antes de agir (*kill
  switch*). Sorte, não defesa.
- **Lições:** gestão de patches é defesa de incidentes; SMB não deve circular livre entre estações nem estar exposto
  na internet; protocolos antigos (SMBv1) devem ser desligados.

## NotPetya (2017): o ataque disfarçado de ransomware

- **O que aconteceu:** semanas depois, um malware atingiu empresas globais como Maersk e Merck, com prejuízo
  estimado em bilhões de dólares. Parecia ransomware, mas **não havia como recuperar**: era um *wiper*.
- **Vetor:** a atualização de um software de contabilidade ucraniano (M.E.Doc) foi adulterada. Dentro das redes, o
  malware combinava EternalBlue com **roubo de credenciais da memória** e execução remota (PsExec, WMI), o que o
  espalhava mesmo em máquinas com o patch aplicado.
- **Recuperação marcante:** a Maersk reconstruiu o Active Directory a partir de um controlador de domínio que estava
  desligado por falta de energia em um escritório na África, uma cópia offline por acaso.
- **Lições:** atualização de fornecedor também é vetor (*supply chain*); credenciais de administrador espalhadas
  pelas máquinas transformam um incidente em catástrofe; tenha cópia **offline** do que é vital, de propósito.

## SolarWinds (2020): a atualização assinada

- **O que aconteceu:** atacantes ligados à inteligência russa (APT29) inseriram uma porta dos fundos (SUNBURST) no
  processo de compilação do Orion, software de monitoramento. Cerca de 18 mil clientes instalaram a atualização
  assinada.
- **Descoberta:** a FireEye investigou o roubo das próprias ferramentas de Red Team e encontrou a origem. O
  atacante esperava dias antes de agir, usava nomes parecidos com os do Orion e escolhia poucos alvos para ir
  adiante.
- **Técnica de destaque:** *Golden SAML*: com o certificado de assinatura do ADFS, o atacante forjava acessos à
  nuvem (Microsoft 365) sem passar pelo MFA.
- **Lições:** software confiável pode ser o vetor; servidores de monitoramento e gestão têm privilégio altíssimo e
  merecem monitoramento próprio (conexões de saída, processos filhos); identidade híbrida (AD + nuvem) precisa de
  proteção do certificado de assinatura e de detecção de tokens anormais.

## Uber (2016 e 2022): credenciais e engenharia social

- **2016:** atacantes acharam credenciais da AWS em um repositório privado do GitHub usado por engenheiros e
  copiaram dados de dezenas de milhões de usuários e motoristas. A empresa pagou os atacantes como se fosse um
  programa de *bug bounty* e não comunicou o vazamento por um ano. O então diretor de segurança acabou condenado
  nos EUA por ocultar o caso.
- **2022:** um atacante obteve a senha de um prestador de serviço e bombardeou o celular dele com pedidos de MFA,
  depois mandou mensagem fingindo ser do suporte. Com o acesso aprovado, achou um script com a senha de
  administrador de um cofre de senhas.
- **Lições:** segredos não ficam em código (use varredura de segredos nos repositórios); **esconder um incidente é
  pior do que o incidente**; MFA por notificação simples é vulnerável à fadiga (use correspondência de número ou
  FIDO2); scripts com senhas em compartilhamentos são achados certeiros para o atacante.

## Colonial Pipeline (2021): uma conta esquecida

- **O que aconteceu:** o grupo de ransomware DarkSide entrou na maior rede de oleodutos de combustível dos EUA. A
  empresa parou a operação por precaução, o que gerou falta de combustível em vários estados, e pagou cerca de
  US$ 4,4 milhões. O FBI recuperou depois parte do valor.
- **Vetor:** uma conta de VPN antiga, que não era mais usada, sem MFA, cuja senha apareceu em um vazamento.
- **Lições:** contas inativas devem ser desativadas; todo acesso remoto exige MFA; a decisão de parar a operação
  foi tomada porque não se sabia o alcance do ataque nos sistemas de cobrança, ou seja, **visibilidade** também é
  continuidade de negócio.

## Log4Shell (2021) e MOVEit (2023): falhas em massa

- **Log4Shell** (CVE-2021-44228): uma falha na biblioteca Java Log4j permitia executar código só fazendo o sistema
  registrar um texto. Estava em milhares de produtos, e muitas empresas não sabiam onde usavam a biblioteca.
- **MOVEit** (CVE-2023-34362): uma falha em um software de transferência de arquivos foi explorada em massa pelo
  grupo Cl0p, que roubou dados de milhares de organizações em poucos dias, sem cifrar nada, só para extorsão.
- **Lições:** inventário de software e de componentes (SBOM) é pré-requisito de resposta; sistemas expostos à
  internet precisam de correção em horas ou dias quando entram no [KEV](/posts/projeto-final-n2-simulado-kev/);
  depois de corrigir, **cace sinais de exploração anterior**.

## O padrão que se repete

| Falha | Casos |
|---|---|
| Correção atrasada em sistema exposto ou crítico | WannaCry, MOVEit, Log4Shell |
| Credencial sem MFA ou mal guardada | Colonial, Uber |
| Privilégio excessivo e credenciais reutilizáveis na rede | NotPetya, Uber 2022 |
| Confiança cega em fornecedor | NotPetya, SolarWinds |
| Falta de visibilidade e de inventário | Colonial, Log4Shell |
| Comunicação tardia ou ocultação | Uber 2016 |

## Onde ler casos reais

- **Microsoft Incident Response (antigo DART):** publica relatos de casos e análises no blog de segurança da Microsoft.
- **CISA:** alertas e *advisories* conjuntos com detalhes técnicos e IOCs, e os *Incident and Vulnerability Response
  Playbooks* para o governo americano, úteis como modelo.
- **Cyber Safety Review Board** (EUA): relatórios independentes sobre casos como Log4j e o grupo Lapsus$.
- **The DFIR Report:** intrusões reais reconstruídas passo a passo, com linha do tempo, técnicas e regras.

Uma prática excelente para o time: a cada mês, um analista apresenta um desses casos e responde "estaríamos
protegidos? veríamos o ataque? em que fase?". As respostas viram itens do plano de melhoria.

## Teste seu conhecimento

1. Por que o NotPetya se espalhou mesmo em máquinas com a correção do EternalBlue?
2. Que falha simples abriu a porta no caso Colonial Pipeline?
3. O que a SolarWinds ensina sobre servidores de monitoramento e gestão?

<details markdown="1">
<summary>Respostas</summary>

1. Porque também roubava credenciais da memória e usava ferramentas administrativas (PsExec, WMI) para se mover
   com essas credenciais. O patch não protege contra uso de senha válida.
2. Uma conta de VPN inativa, sem MFA, com a senha exposta em um vazamento.
3. Que eles têm acesso privilegiado a grande parte da rede e por isso são alvos valiosos. Precisam de
   monitoramento próprio (conexões de saída, processos, atualizações) e de proteção como qualquer ativo crítico.

</details>

---
title: "Escopo, autorização e regras de engajamento: testar ataques sem virar o incidente"
icone: file-signature
date: 2026-12-11 10:10:00 -0300
categories: [Purple Team, N3]
tags: [purple team, regras de engajamento, autorização, ética, escopo, legislação]
description: "O que precisa estar definido antes de qualquer teste com técnicas de ataque: autorização formal, escopo, ambientes, técnicas proibidas, horários, comunicação, critérios de parada, tratamento de dados e o enquadramento legal no Brasil."
image:
  path: /assets/img/posts/escopo-e-regras-de-engajamento.webp
  alt: "Capa: Escopo, autorização e regras de engajamento: testar ataques sem virar o incidente"
---

O Purple Team executa técnicas de ataque **reais**. Sem regras claras, um teste bem-intencionado pode derrubar um
sistema, expor dados, disparar uma resposta a incidente desnecessária ou até configurar crime. As **regras de
engajamento** (RoE) são o documento que transforma o teste em atividade autorizada, previsível e segura.

## Por que isso não é burocracia

- **Legal:** no Brasil, invadir dispositivo informático alheio sem autorização é crime (art. 154-A do Código Penal,
  incluído pela Lei 12.737/2012 e endurecido pela Lei 14.155/2021). A autorização expressa de quem tem poder para
  concedê-la é o que separa o teste do crime.
- **Operacional:** define o que fazer se algo der errado, evitando que um teste vire um incidente.
- **Proteção de dados:** testes podem tocar dados pessoais, o que envolve a LGPD.
- **Confiança:** o SOC e os donos dos sistemas sabem o que esperar.

## O que o documento precisa ter

| Item | Exemplo |
|---|---|
| **Objetivo** | Validar a detecção das técnicas de ransomware do perfil de ameaça 2026 |
| **Autorização** | Assinada por quem tem autoridade sobre os sistemas (CISO e diretor de TI), com data de validade |
| **Escopo** | Domínio do laboratório inteiro; em produção, apenas `WS-PURPLE-01` e `SRV-PURPLE-01` e a conta `purple.teste` |
| **Fora do escopo** | Controladores de domínio de produção, sistemas industriais, sistemas de clientes, serviços de terceiros sem autorização deles |
| **Técnicas permitidas** | Lista do plano (com IDs do ATT&CK) |
| **Técnicas proibidas** | Negação de serviço, cifragem real de arquivos, exfiltração de dados reais, engenharia social fora da campanha aprovada, alteração de produção sem reversão |
| **Janelas** | Dias úteis, 9h–17h; mudanças em produção só na janela de manutenção |
| **Origem dos testes** | IPs, máquinas e contas usadas pelos operadores (para o SOC distinguir) |
| **Comunicação** | Canal dedicado, contatos de todos os donos, quem pode mandar parar |
| **Critérios de parada** | Qualquer impacto em disponibilidade, acesso inesperado a dados sensíveis, atividade suspeita real detectada durante o teste |
| **Tratamento de dados** | Evidências guardadas criptografadas, acesso restrito, descarte ao final; credenciais obtidas nunca reutilizadas fora do teste |
| **Limpeza** | Remover contas, tarefas, serviços, arquivos e regras temporárias; checklist assinado |

## Laboratório, homologação e produção

| Ambiente | O que é aceitável |
|---|---|
| **Laboratório** | Praticamente tudo, inclusive PoCs, dump de credenciais e malware real em amostras controladas |
| **Homologação** | Testes que alteram configuração, com cópia do ambiente e dono ciente |
| **Produção** | Só testes seguros: técnicas atômicas inofensivas, contas e máquinas dedicadas, verificações não destrutivas, eventos de teste injetados no SIEM |

Regra prática: **se o teste pode causar dano, expor segredo real ou não puder ser desfeito, ele vai para o
laboratório.**

## O SOC sabe ou não sabe?

| Modelo | Quando usar |
|---|---|
| **SOC ciente e participando** (o Purple "clássico") | Melhorar regras, treinar, validar cobertura |
| **SOC não sabe, com "controle branco"** | Medir detecção e resposta reais; um coordenador ciente (o "controle branco") pode confirmar que é teste e evitar escalonamento indevido |

No segundo modelo, combine uma **palavra de verificação**: se o SOC escalar, o coordenador confirma o teste. E se o
SOC encontrar atividade suspeita **que não está no plano**, ela é tratada como incidente real até prova em
contrário.

## Durante o exercício

- Registre cada ação com horário, máquina, conta e comando (o *log do operador*).
- Pare imediatamente em qualquer critério de parada e comunique.
- Não saia do escopo, mesmo que "seria fácil" ir além. Achados fora do escopo são relatados, não explorados.

## Depois

- Limpeza conferida pelo dono do sistema.
- Evidências guardadas conforme o combinado e descartadas no prazo.
- Senhas das contas usadas trocadas.
- Relatório (aula de [relatório de Purple Team](/posts/relatorio-purple-team/)).

## Teste seu conhecimento

1. O que separa juridicamente um teste de invasão de um crime?
2. Cite três técnicas que normalmente ficam proibidas em produção.
3. O que fazer se, durante o exercício, o SOC encontrar uma atividade suspeita que não está no plano?

<details markdown="1">
<summary>Respostas</summary>

1. A autorização expressa e prévia de quem tem autoridade sobre os sistemas, com escopo definido.
2. Por exemplo: negação de serviço, cifragem real de arquivos, exfiltração de dados reais, dump de credenciais
   reais e alterações sem plano de reversão.
3. Tratar como incidente real até prova em contrário, comunicar o coordenador e, se necessário, pausar o exercício.

</details>

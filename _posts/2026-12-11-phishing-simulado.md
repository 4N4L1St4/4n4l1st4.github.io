---
title: "Phishing simulado: campanhas autorizadas e a validação da cadeia de defesa do e-mail"
icone: fish-fins
date: 2026-12-11 08:40:00 -0300
categories: [Purple Team, N1]
tags: [purple team, phishing, gophish, conscientização, e-mail, detecção]
description: "Como planejar uma simulação de phishing ética, o que medir além da taxa de cliques, como testar cada camada da defesa de e-mail (filtro, sandbox, usuário, SOC) e o que deve aparecer nos logs."
image:
  path: /assets/img/posts/phishing-simulado.webp
  alt: "Capa: Phishing simulado: campanhas autorizadas e a validação da cadeia de defesa do e-mail"
---

O phishing continua entre os vetores de entrada mais comuns. Uma simulação bem feita não serve para "pegar" quem
clica: serve para medir **toda a cadeia de defesa**, do filtro de e-mail até a resposta do SOC, e para treinar as
pessoas a reportar.

## Planejamento e ética

> Simulação de phishing envolve pessoas. Precisa de aprovação formal (segurança, RH e jurídico), escopo claro e
> regras para proteger os participantes. Nunca colete senhas reais: a página de destino só registra que houve
> envio, sem armazenar o que foi digitado.
{: .prompt-danger }

Definições necessárias:

- **público-alvo** e exceções (por exemplo, pessoas afastadas);
- **temas proibidos:** saúde, demissões, benefícios, salários, tragédias. Simulações cruéis destroem a confiança;
- **o que acontece com quem clica:** página educativa imediata, nunca punição ou exposição pública;
- **comunicação** prévia com o SOC e o suporte (ou não, se o objetivo for testar a resposta, com um coordenador
  ciente para evitar escalonamentos indevidos).

## Ferramentas

| Ferramenta | Tipo | Observação |
|---|---|---|
| **GoPhish** | Open source | Campanhas, modelos, páginas de destino e relatórios |
| Simulador da própria plataforma de e-mail (ex.: *Attack simulation training* do Microsoft Defender for Office 365) | Comercial, integrado | Não exige liberar o remetente no filtro |
| Plataformas de conscientização | Comercial | Simulação + treinamento |

## O que medir

A taxa de cliques é a métrica menos útil sozinha. Meça a cadeia:

| Camada | Pergunta | Métrica |
|---|---|---|
| Filtro de e-mail | A mensagem chegou à caixa de entrada? | Entregues, em quarentena, em spam |
| Usuário | Quantos abriram, clicaram, enviaram dados, **reportaram**? | Taxa de **reporte** e tempo até o primeiro reporte |
| SOC | O reporte virou caso? O e-mail foi removido de todas as caixas? | Tempo entre o primeiro reporte e a remoção |
| Endpoint | Se havia anexo de teste, o que o EDR viu? | Registrado, alertado, bloqueado |

A métrica mais importante é o **tempo até o primeiro reporte** somado ao **tempo de reação do SOC**: um único
reporte rápido, tratado bem, protege todos os outros destinatários.

## Testando a defesa de e-mail (sem enganar ninguém)

Além das campanhas com pessoas, o Purple Team testa os controles técnicos diretamente, enviando para **caixas de
teste**:

| Teste | O que valida |
|---|---|
| Remetente falsificando o domínio da empresa | SPF, DKIM e **DMARC** com política `reject` |
| Domínio parecido (*typosquatting*) | Detecção de domínios semelhantes, aviso de remetente externo |
| Anexo com arquivo de teste **EICAR** | Antimalware de e-mail |
| Documento com macro inofensiva | Bloqueio de macros, sandbox de anexos |
| Link para URL recém-registrada | Reescrita de links, análise no clique |
| Arquivo compactado com senha | Política para anexos que o filtro não consegue abrir |

## O que deve aparecer nos logs

Cada simulação também testa as regras do SOC:

- **Gateway de e-mail:** mensagem recebida, veredito, ações do usuário (reporte).
- **Proxy/DNS:** acesso ao domínio da campanha.
- **Endpoint:** processo filho de cliente de e-mail ou navegador (ex.: Office abrindo `powershell.exe`), se houver
  anexo de teste com comportamento.
- **Identidade:** em campanhas com página de login falsa de teste, nenhuma credencial é coletada; mas o SOC pode
  validar se a regra de "login de local incomum" funciona com contas de teste.

Use a [aula de playbooks de resposta](/posts/playbooks-de-resposta/) como guia para o SOC investigar o reporte como se
fosse real.

## Depois da campanha

1. Relatório com métricas por camada, sem nomes de pessoas.
2. Treinamento curto e direcionado (por área, não por indivíduo).
3. Correções técnicas: DMARC, regras do filtro, bloqueio de tipos de anexo.
4. Repetir periodicamente variando temas e dificuldade, e acompanhar a **evolução** da taxa de reporte.

## Teste seu conhecimento

1. Por que a taxa de reporte é mais importante que a taxa de cliques?
2. Por que a página de destino da simulação não deve armazenar o que foi digitado?
3. Como testar o DMARC da empresa sem envolver usuários?

<details markdown="1">
<summary>Respostas</summary>

1. Porque um reporte rápido permite ao SOC remover a mensagem de todas as caixas e bloquear o domínio, protegendo
   quem ainda não abriu. Cliques sempre vão acontecer; o reporte é a defesa que funciona.
2. Porque coletar senhas reais cria risco (vazamento, uso indevido) e quebra a confiança dos funcionários. A
   simulação só precisa registrar que houve envio.
3. Enviando, para caixas de teste, mensagens que falsificam o domínio da empresa como remetente e verificando se
   são rejeitadas conforme a política DMARC.

</details>

---
title: "LGPD na prática: o que um termo de confidencialidade com fornecedor precisa ter"
icone: scale-balanced
date: 2026-12-10 09:20:00 -0300
categories: [Fundamentos, Governança e Normas]
tags: [fundamentos, lgpd, governança, terceiros]
description: "Conceitos básicos da LGPD e um checklist dos elementos de um termo de confidencialidade e proteção de dados para fornecedores e POCs."
image:
  path: /assets/img/posts/lgpd-termo-confidencialidade.webp
  alt: "Capa: LGPD na prática: o que um termo de confidencialidade com fornecedor precisa ter"
---

Sempre que um fornecedor vai acessar dados da empresa, seja num contrato, num suporte ou numa **prova de
conceito (POC)** de uma ferramenta, a segurança precisa garantir que existe um termo cobrindo a proteção
desses dados. Vazamentos por **terceiros** estão entre as causas mais comuns de incidentes.

> Este post é um material técnico de apoio, não um parecer jurídico. O texto final do termo deve ser
> validado pelo jurídico e pelo encarregado (DPO) da sua organização.
{: .prompt-warning }

## O básico da LGPD

A **Lei Geral de Proteção de Dados** (Lei nº 13.709/2018) regula o tratamento de **dados pessoais**: qualquer
informação que identifique ou possa identificar uma pessoa.

| Termo | Significado |
|---|---|
| **Dado pessoal** | Nome, CPF, e-mail, IP, localização… |
| **Dado pessoal sensível** | Saúde, biometria, religião, origem racial, opinião política, vida sexual, dado genético |
| **Titular** | A pessoa a quem o dado se refere |
| **Controlador** | Quem decide o que fazer com o dado (normalmente a sua empresa) |
| **Operador** | Quem trata o dado em nome do controlador (o fornecedor) |
| **Encarregado (DPO)** | O canal entre empresa, titulares e a ANPD |
| **ANPD** | Autoridade Nacional de Proteção de Dados, que fiscaliza e aplica sanções |

Princípios do art. 6º mais ligados à segurança: **finalidade**, **adequação**, **necessidade** (usar o mínimo
de dados), **segurança**, **prevenção** e **responsabilização e prestação de contas**.

O **art. 46** obriga controlador e operador a adotar medidas técnicas e administrativas para proteger os dados.
As sanções incluem advertência, bloqueio ou eliminação dos dados e multa de até **2% do faturamento**,
limitada a **R$ 50 milhões por infração**.

## Checklist do termo de confidencialidade

### 1. Identificação das partes
- Razão social, CNPJ e endereço da contratante e da contratada.
- Representante legal de cada parte.
- Papel de cada uma na LGPD (**controlador** e **operador**).

### 2. Objeto e finalidade
Para que os dados serão usados, de forma **específica**.
> Exemplo: "Execução de prova de conceito da ferramenta X, no período de 01/03 a 31/03."

### 3. Base legal
Referência à LGPD e à hipótese de tratamento (art. 7º; art. 11 se houver dado sensível), além dos princípios
de finalidade, adequação, necessidade e segurança.

### 4. Dados tratados
Quais categorias de dados pessoais o fornecedor vai acessar (cadastrais, de clientes, logs de acesso…).
**Prefira dados anonimizados ou mascarados em POCs.** Se não for possível, justifique.

### 5. Prazo de retenção
Por quanto tempo os dados podem ficar com o fornecedor.
> Exemplo: "Durante a POC, com eliminação em até 5 dias úteis após o encerramento."

### 6. Medidas de segurança exigidas
- Criptografia em trânsito e em repouso.
- Controle de acesso com MFA e princípio do menor privilégio.
- Registro (logs) de quem acessou o quê.
- Local de armazenamento e se haverá **transferência internacional** de dados.

### 7. Vedação de uso e compartilhamento
- Proibição de compartilhar com terceiros ou subcontratados sem autorização por escrito.
- Uso **exclusivo** para a finalidade contratada.
- Proibição de uso dos dados, mesmo anonimizados, para treinar modelos ou para outros fins.

### 8. Incidentes de segurança
- Prazo para o fornecedor **avisar a contratante** de qualquer incidente (ex.: 24 horas).
- Informações mínimas da notificação: o que aconteceu, quais dados, quantos titulares, medidas tomadas.
- Lembre que o controlador precisa comunicar à ANPD e aos titulares os incidentes com risco ou dano relevante,
  em prazo curto definido pela ANPD. Por isso o aviso do fornecedor precisa ser rápido.

### 9. Devolução e descarte
- Devolução ou eliminação segura de todos os dados e cópias, inclusive backups.
- **Comprovante de descarte** assinado.

### 10. Pessoas autorizadas
Lista de quem, do lado do fornecedor, terá acesso: nome, função e e-mail corporativo. Qualquer mudança deve ser comunicada.

### 11. Auditoria
Direito da contratante de auditar processos e pedir evidências (logs, relatórios, certificações como ISO 27001).

### 12. Responsabilidades e penalidades
- O fornecedor responde pelos atos de seus funcionários e subcontratados.
- Penalidades contratuais, sem prejuízo das sanções legais.

### 13. Disposições gerais e assinatura
- Legislação aplicável e foro.
- Validade da assinatura eletrônica (MP 2.200-2/2001 e Lei 14.063/2020).
- Assinatura digital com identificação clara dos signatários.

## Papel da segurança da informação

- Verificar se o termo existe **antes** de liberar qualquer acesso.
- Liberar acesso com **prazo de expiração** e só ao necessário.
- Registrar e revisar os acessos do fornecedor durante o projeto.
- Ao final, **revogar acessos** e cobrar o comprovante de descarte.

---
title: "Autenticação: senhas, hashes, MFA e tokens"
icone: key
date: 2026-12-10 12:20:00 -0300
categories: [Blue Team, N1]
tags: [blue team, autenticação, mfa, hash, senhas, jwt]
description: "Como senhas são armazenadas, por que alguns hashes são fracos, quais formas de MFA resistem a phishing e como tokens são roubados e reutilizados."
image:
  path: /assets/img/posts/autenticacao-mfa-hashes-tokens.webp
  alt: "Capa: Autenticação: senhas, hashes, MFA e tokens"
---

A maior parte dos ataques não "invade": **faz login**. Credencial vazada, senha fraca ou sessão roubada são a
porta de entrada mais comum. Entender autenticação é entender onde essa porta está aberta.

## Fatores de autenticação

| Fator | Exemplo |
|---|---|
| Algo que você **sabe** | Senha, PIN |
| Algo que você **tem** | Celular com app autenticador, chave FIDO2, smartcard |
| Algo que você **é** | Biometria |

**MFA** é combinar fatores de **tipos diferentes**. Senha + pergunta secreta não é MFA: são dois fatores do mesmo tipo.

## Como senhas devem ser guardadas

Senha nunca é guardada em texto: guarda-se um **hash**, uma "impressão digital" de tamanho fixo que não dá para
reverter. No login, o sistema calcula o hash do que foi digitado e compara.

O problema: o atacante que rouba a base de hashes pode testar bilhões de senhas por segundo **offline**. Por isso
a escolha do algoritmo importa:

| Algoritmo | Uso para senha | Motivo |
|---|---|---|
| MD5, SHA-1 | Não | Rápidos demais; colisões conhecidas |
| SHA-256 puro | Não | Rápido demais para senha (feito para ser rápido) |
| NTLM (Windows) | Fraco | MD4 sem salt; vale como senha em **pass-the-hash** |
| bcrypt, scrypt | Sim | Lentos e com custo ajustável |
| **Argon2id** | Sim (recomendado) | Lento e exige memória, o que dificulta GPUs |

O **salt** é um valor aleatório diferente para cada usuário, misturado à senha antes do hash. Ele impede o uso de
tabelas pré-calculadas (*rainbow tables*) e faz duas senhas iguais terem hashes diferentes.

```bash
# veja na prática: o mesmo texto com salts diferentes gera hashes diferentes
openssl passwd -6 -salt AAAA Senha123
openssl passwd -6 -salt BBBB Senha123
```

## Política de senhas moderna

As recomendações atuais (NIST SP 800-63B) mudaram bastante:

- Priorize o **tamanho**: no mínimo 12–15 caracteres, aceitando frases longas.
- **Bloqueie senhas vazadas e óbvias** (`Empresa@2026`, `Verao2026!`) com uma lista de senhas proibidas.
- **Não force troca periódica** sem motivo: isso só gera `Senha01`, `Senha02`… Troque quando houver suspeita de vazamento.
- Incentive **gerenciadores de senha** (Bitwarden, KeePassXC).

## MFA: nem todo segundo fator é igual

| Método | Resiste a phishing? | Observação |
|---|---|---|
| SMS / ligação | Não | Vulnerável a SIM swap e a páginas falsas que repassam o código |
| Código TOTP (app) | Não | A página falsa pede o código e usa na hora |
| Push "Aprovar?" | Não | Vulnerável a **MFA fatigue** (bombardeio de pedidos até a vítima aceitar) |
| Push com **número** | Parcialmente | O usuário digita o número mostrado no login, o que reduz o fatigue |
| **FIDO2 / passkeys / Windows Hello** | **Sim** | A chave só responde para o domínio verdadeiro |

> Kits de phishing modernos (*adversary-in-the-middle*, como Evilginx) ficam entre a vítima e o site real e
> roubam o **cookie de sessão** depois do MFA. Só FIDO2/passkeys resolvem isso na raiz.
{: .prompt-warning }

## Tokens e sessões

Depois do login, o sistema entrega um **token** ou **cookie de sessão**. Quem tiver esse valor **é** o
usuário, sem precisar de senha nem de MFA.

| Tipo | Onde aparece | Risco |
|---|---|---|
| Cookie de sessão | Navegador | Roubado por infostealer ou phishing AiTM |
| **JWT** | APIs (`Authorization: Bearer eyJ...`) | Sem expiração curta, vale por muito tempo; `alg: none` aceito por servidor mal configurado |
| OAuth refresh token | Apps de nuvem (M365, Google) | Gera novos tokens por dias ou meses |
| Ticket Kerberos | Windows/AD | Pass-the-ticket, Golden/Silver Ticket |

Um JWT é só Base64. Dá para ler o conteúdo sem chave (a assinatura protege a **integridade**, não o **sigilo**):

```bash
echo 'eyJzdWIiOiIxMjM0IiwibmFtZSI6ImFuYSIsImV4cCI6MTc2NTQwMDAwMH0' | base64 -d 2>/dev/null; echo
```

Nunca coloque dados sensíveis dentro de um JWT.

## O que o Blue Team monitora

- Falhas em massa: força bruta (uma conta) e **password spray** (muitas contas). Veja a
  [regra de password spray](/deteccao/win-password-spray/).
- Login com sucesso **depois** de várias falhas ([regra para SSH](/deteccao/linux-ssh-sucesso-apos-falhas/)).
- Viagem impossível: o mesmo usuário em dois países em minutos.
- Muitos pedidos de MFA negados seguidos de um aprovado (MFA fatigue).
- Login de contas sem MFA, contas de serviço logando de forma interativa.
- Uso do mesmo token de sessão a partir de IPs ou dispositivos diferentes.

## Teste seu conhecimento

1. Por que SHA-256 puro não é adequado para guardar senhas?
2. Qual forma de MFA resiste a uma página de phishing que repassa tudo ao site verdadeiro?
3. O atacante roubou o cookie de sessão do Microsoft 365 de um usuário com MFA. Trocar a senha resolve?

<details markdown="1">
<summary>Respostas</summary>

1. Porque é rápido demais: GPUs testam bilhões de tentativas por segundo. Use Argon2id, scrypt ou bcrypt.
2. FIDO2/passkeys, porque a chave verifica o domínio antes de responder.
3. Não sozinha. É preciso **revogar as sessões e tokens** do usuário (ex.: *Revoke sessions* no Entra ID),
   além de trocar a senha e investigar como o cookie foi roubado.

</details>

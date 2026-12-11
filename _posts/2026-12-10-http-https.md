---
title: "HTTP e HTTPS: requisições, respostas, cabeçalhos e TLS"
icone: lock
date: 2026-12-10 09:00:00 -0300
categories: [Fundamentos, Redes]
tags: [fundamentos, redes, http, tls, web]
description: "A anatomia de uma requisição web, métodos, códigos de status, cabeçalhos que importam para segurança e o que o TLS protege (e o que não protege)."
image:
  path: /assets/img/posts/http-https.webp
  alt: "Capa: HTTP e HTTPS: requisições, respostas, cabeçalhos e TLS"
---

A maior parte do tráfego de uma empresa é **HTTP/HTTPS**, inclusive o de muitos malwares, que se escondem no
meio da navegação legítima. Entender o protocolo é o que permite ler logs de proxy, de WAF e de servidores web.

## Requisição e resposta

O HTTP é texto (no HTTP/1.1) e segue o modelo **pedido → resposta**:

```http
GET /login?next=/painel HTTP/1.1
Host: app.empresa.com
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)
Cookie: sessao=a8f3...
Accept: text/html
```

```http
HTTP/1.1 200 OK
Content-Type: text/html; charset=utf-8
Set-Cookie: sessao=b91c...; Secure; HttpOnly; SameSite=Lax
Strict-Transport-Security: max-age=31536000
```

## Métodos

| Método | Uso | Observação de segurança |
|---|---|---|
| `GET` | Ler um recurso | Parâmetros vão na URL e ficam em logs e histórico. Nunca envie senha por GET |
| `POST` | Enviar dados (formulário, upload, API) | Muito usado em exfiltração e C2 |
| `PUT` / `PATCH` | Criar ou alterar | Se habilitado sem autenticação, permite gravar arquivos |
| `DELETE` | Apagar | Idem |
| `OPTIONS` | Descobrir métodos permitidos | Comum em scanners |
| `HEAD` | Igual ao GET, sem o corpo | Comum em scanners e verificações |

## Códigos de status

| Faixa | Significado | Exemplos |
|---|---|---|
| 1xx | Informativo | 101 Switching Protocols (WebSocket) |
| 2xx | Sucesso | 200 OK, 204 No Content |
| 3xx | Redirecionamento | 301 permanente, 302 temporário |
| 4xx | Erro do cliente | 400, **401** não autenticado, **403** proibido, **404** não encontrado, 429 excesso de requisições |
| 5xx | Erro do servidor | 500 erro interno, 502/503 indisponível |

Padrões que chamam atenção nos logs:

- Muitos **404** de um mesmo IP: varredura de diretórios (`gobuster`, `dirb`).
- Muitos **401/403** seguidos de um **200** no login: força bruta que deu certo.
- **500** logo após parâmetros com `'`, `--` ou `<script>`: tentativa de injeção que causou erro.

## Cabeçalhos que importam

| Cabeçalho | Para que serve | Por que olhar |
|---|---|---|
| `Host` | Qual site no servidor | Valores estranhos indicam scanner ou ataque de *host header* |
| `User-Agent` | Identifica o cliente | `curl`, `python-requests`, `sqlmap`, `Nmap` ou vazio em estação de usuário é suspeito |
| `Referer` | De onde veio o clique | Ajuda a reconstruir a navegação até um phishing |
| `Cookie` / `Set-Cookie` | Sessão | Roubo de cookie = sequestro de sessão |
| `X-Forwarded-For` | IP original atrás de proxy/balanceador | Pode ser falsificado pelo cliente |
| `Content-Type` | Formato do corpo | Upload com tipo diferente da extensão |

Cabeçalhos de proteção que um site deveria enviar: `Strict-Transport-Security` (HSTS),
`Content-Security-Policy`, `X-Content-Type-Options: nosniff` e `X-Frame-Options`. Cookies de sessão devem ter
`Secure`, `HttpOnly` e `SameSite`.

Verifique qualquer site:

```bash
curl -sI https://example.com
```

## HTTPS e TLS

O **HTTPS** é o HTTP dentro de um túnel **TLS**. O TLS garante:

- **Confidencialidade**: quem está no meio não lê o conteúdo.
- **Integridade**: o conteúdo não é alterado no caminho.
- **Autenticidade do servidor**: o certificado prova que o servidor é dono do domínio.

O que o TLS **não** garante:

> O cadeado **não significa que o site é confiável**. Ele só diz que a conexão é cifrada com quem tem o
> certificado daquele domínio. Sites de phishing usam HTTPS com certificados gratuitos normalmente.
{: .prompt-danger }

Mesmo com HTTPS, o defensor ainda vê **IP de destino**, **SNI** (o nome do site enviado no início do TLS),
**dados do certificado**, volume e horário. Com isso dá para detectar muita coisa sem abrir o conteúdo. Para ver o
conteúdo, empresas usam **inspeção TLS** no proxy ou firewall.

```bash
openssl s_client -connect example.com:443 -servername example.com </dev/null | openssl x509 -noout -subject -issuer -dates
```

## Ataques comuns via HTTP

| Ataque | Ideia | Exemplo de sinal no log |
|---|---|---|
| SQL injection | Parâmetro vira comando SQL | `id=1' OR '1'='1` |
| XSS | Parâmetro vira script na página | `q=<script>alert(1)</script>` |
| Path traversal | Sair da pasta do site | `file=../../../../etc/passwd` |
| Command injection | Parâmetro vira comando do sistema | `host=8.8.8.8;id` |
| Força bruta | Muitas tentativas de login | Rajada de `POST /login` com 401 |
| Webshell | Arquivo malicioso enviado ao servidor | `POST /uploads/img.php?cmd=whoami` |

Esses ataques são o alvo de um **WAF** e dos casos de uso de detecção web na aba [Detecção](/deteccao/).

## Teste seu conhecimento

1. Qual a diferença entre os códigos 401 e 403?
2. Um site com cadeado no navegador pode ser de phishing?
3. Num log de proxy, uma estação de usuário faz `POST` a cada 60 segundos para o mesmo domínio, com `User-Agent` vazio. O que investigar?

<details markdown="1">
<summary>Respostas</summary>

1. 401: não autenticado (faltam credenciais válidas). 403: autenticado ou não, sem permissão para o recurso.
2. Sim. HTTPS só garante a conexão cifrada, não a legitimidade do site.
3. Possível beaconing de malware: identificar o processo na estação, checar a reputação do domínio e o volume enviado.

</details>

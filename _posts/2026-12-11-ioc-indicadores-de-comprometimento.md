---
title: "IOC: indicadores de comprometimento e a Pirâmide da Dor"
icone: fingerprint
date: 2026-12-10 12:50:00 -0300
categories: [Blue Team, N1]
tags: [blue team, ioc, threat intelligence, hunting]
description: "O que são IOCs, como procurá-los no SIEM e no EDR, por que hashes e IPs envelhecem rápido e como usar a Pirâmide da Dor para priorizar."
image:
  path: /assets/img/posts/ioc-indicadores-de-comprometimento.webp
  alt: "Capa: IOC: indicadores de comprometimento e a Pirâmide da Dor"
---

Um **IOC** (*Indicator of Compromise*) é um vestígio técnico de que uma ameaça passou ou está passando pelo
ambiente: o hash de um malware, o domínio de um servidor de comando e controle, uma chave de registro de
persistência.

## Tipos de IOC

| Tipo | Exemplo | Onde procurar |
|---|---|---|
| Hash de arquivo | `SHA256: 0db64fe874c6b77675f8ac7b0f4bb5bcab114451e6b06f7ecf836bca074163a8` | EDR, Sysmon (evento 1, campo `Hashes`), antivírus |
| IP | `203.0.113.66` | Firewall, proxy, NetFlow |
| Domínio / URL | `update-cdn-secure[.]com/p.php` | DNS, proxy, e-mail |
| E-mail | Remetente, assunto, anexo | Gateway de e-mail |
| Artefato de host | Chave `HKCU\...\Run\Updater`, tarefa `\GoogleUpdateCore`, mutex | EDR, registro, Sysmon (12/13) |
| Artefato de rede | User-Agent, certificado TLS (hash JA3/JA4), URI padrão do C2 | Proxy, Zeek |

> Ao compartilhar IOCs em relatórios, use **defang**: `hxxps://mal[.]com`, `203.0.113[.]66`. Assim ninguém clica
> por acidente e as ferramentas não transformam o texto em link.
{: .prompt-tip }

## A Pirâmide da Dor

David Bianco organizou os indicadores pelo **trabalho que dá ao atacante** trocá-los:

```text
              /\        TTPs ............... muito difícil (mudar o jeito de operar)
             /  \       Ferramentas ........ difícil (reescrever ou trocar ferramenta)
            /    \      Artefatos de host/rede  incômodo
           /      \     Domínios ........... simples (registrar outro)
          /        \    IPs ................ fácil (trocar de servidor)
         /__________\   Hashes ............. trivial (mudar um byte)
```

Bloquear um hash é útil para o ataque de **hoje**. Detectar um **comportamento** (por exemplo, "Office criando
PowerShell codificado") pega a próxima variante também. Por isso o Blue Team usa IOCs para resposta rápida e
investe em detecção por comportamento (TTP) para o longo prazo.

## IOC x IOA

- **IOC** responde "isso **já aconteceu** aqui?" (evidência).
- **IOA** (*Indicator of Attack*) responde "isso **está acontecendo**?" (comportamento em curso, como um
  processo lendo a memória do LSASS).

## Procurando IOCs

**Splunk (SPL):**

```text
index=proxy (dest_host="update-cdn-secure.com" OR dest_ip="203.0.113.66")
| stats count min(_time) as primeiro max(_time) as ultimo by src_ip, user
```

**Elastic (KQL):**

```text
dns.question.name : "update-cdn-secure.com" or destination.ip : "203.0.113.66"
```

**Windows, procurando um hash em disco:**

```powershell
Get-ChildItem C:\Users -Recurse -File -ErrorAction SilentlyContinue |
  Where-Object Length -lt 50MB | Get-FileHash -Algorithm SHA256 |
  Where-Object Hash -eq '0DB64FE874C6B77675F8AC7B0F4BB5BCAB114451E6B06F7ECF836BCA074163A8'
```

**Linux:**

```bash
sudo find / -xdev -type f -size -50M -exec sha256sum {} + 2>/dev/null | grep -i 0db64fe874c6b776
grep -rh "203.0.113.66" /var/log/ 2>/dev/null | head
```

## Fontes de IOCs

- Abertas: [abuse.ch](https://abuse.ch/) (URLhaus, MalwareBazaar, ThreatFox), AlienVault OTX, relatórios de fornecedores.
- Governo: CISA (EUA) e CERT.br, com alertas e listas.
- Comunidade e setor: **MISP** compartilhado entre empresas do mesmo segmento.
- Interno: os IOCs dos **seus** incidentes, que são os mais relevantes de todos.

## Cuidados

- **IOCs envelhecem.** IPs de nuvem são reutilizados por outros clientes em dias. Dê **validade** aos indicadores.
- **Contexto importa.** Um IP de CDN ou do Google numa lista de IOCs vai gerar milhares de falsos positivos.
- **Procure para trás:** ao receber um IOC novo, busque no histórico de logs, não só nos eventos futuros.

## Teste seu conhecimento

1. Por que bloquear o hash de um malware tem efeito limitado?
2. Qual a diferença entre IOC e IOA?
3. Por que é importante dar validade a IOCs do tipo IP?

<details markdown="1">
<summary>Respostas</summary>

1. Basta o atacante alterar um byte do arquivo para o hash mudar.
2. O IOC é evidência de algo que aconteceu; o IOA é o comportamento de um ataque em andamento.
3. IPs mudam de dono rápido (nuvem, VPS), e um IP antigo vira falso positivo ou bloqueia um serviço legítimo.

</details>

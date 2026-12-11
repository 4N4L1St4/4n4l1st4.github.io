---
title: "Python para o analista de segurança: logs, IOCs e APIs"
icone: code
date: 2026-12-11 11:10:00 -0300
categories: [Blue Team, N1]
tags: [blue team, python, automação, api, virustotal]
description: "O Python que o analista usa no dia a dia: ler e resumir logs, extrair IOCs de texto, consultar a API do VirusTotal e enviar notificações, com scripts completos."
image:
  path: /assets/img/posts/python-para-seguranca.webp
  alt: "Capa: Python para o analista de segurança: logs, IOCs e APIs"
---

Você não precisa ser programador para automatizar a parte chata do SOC. Com o básico de Python dá para resumir
logs, extrair IOCs de um relatório e consultar reputação em lote, que são tarefas que tomariam horas na mão.

## O mínimo de Python

```python
ips = ["203.0.113.7", "10.0.0.5"]          # lista
contagem = {"203.0.113.7": 12}             # dicionário (chave -> valor)

for ip in ips:                              # laço
    if ip.startswith("10."):                # condição
        print(f"{ip} é interno")            # f-string
    else:
        print(f"{ip} é externo: {contagem.get(ip, 0)} falhas")

def eh_interno(ip: str) -> bool:            # função
    return ip.startswith(("10.", "192.168.", "172.16."))
```

Para scripts de segurança, quase tudo sai da biblioteca padrão: `re` (regex), `collections.Counter`
(contagens), `json`, `csv`, `ipaddress`, `pathlib`, mais o pacote `requests` para APIs.

## 1. Resumir falhas de SSH

```python
#!/usr/bin/env python3
"""Top IPs e usuários com falha de senha no SSH."""
import re
import sys
from collections import Counter

PADRAO = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+)")

ips, usuarios = Counter(), Counter()
with open(sys.argv[1], encoding="utf-8", errors="replace") as log:
    for linha in log:
        m = PADRAO.search(linha)
        if m:
            usuario, ip = m.groups()
            ips[ip] += 1
            usuarios[usuario] += 1

print("IPs com mais falhas:")
for ip, n in ips.most_common(10):
    print(f"  {n:6d}  {ip}")
print("Usuários mais tentados:")
for u, n in usuarios.most_common(10):
    print(f"  {n:6d}  {u}")
```

```bash
sudo python3 falhas_ssh.py /var/log/auth.log
```

## 2. Extrair IOCs de um texto

Útil para colar um relatório ou e-mail e sair com a lista pronta para buscar no SIEM:

```python
#!/usr/bin/env python3
"""Extrai IPs, domínios e hashes de um texto (aceita IOCs com defang)."""
import ipaddress
import re
import sys

texto = sys.stdin.read().replace("[.]", ".").replace("hxxp", "http")

ips = set()
for c in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", texto):
    try:
        if ipaddress.ip_address(c).is_global:      # ignora IPs privados e reservados
            ips.add(c)
    except ValueError:
        pass

dominios = set(re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|info|top|xyz|ru|br|io|online|site)\b", texto, re.I))
sha256 = set(re.findall(r"\b[a-f0-9]{64}\b", texto, re.I))
md5 = set(re.findall(r"\b[a-f0-9]{32}\b", texto, re.I))

for nome, itens in [("IPs", ips), ("Domínios", dominios), ("SHA256", sha256), ("MD5", md5)]:
    print(f"## {nome} ({len(itens)})")
    for i in sorted(itens):
        print(i)
```

```bash
python3 iocs.py < relatorio.txt
```

## 3. Consultar hashes no VirusTotal

A API v3 do VirusTotal tem uma camada gratuita com limite de requisições por minuto (crie uma conta para obter a chave).

```python
#!/usr/bin/env python3
"""Consulta uma lista de hashes no VirusTotal (API v3)."""
import os
import sys
import time

import requests

CHAVE = os.environ["VT_API_KEY"]          # nunca escreva a chave no código
URL = "https://www.virustotal.com/api/v3/files/{}"

for h in (l.strip() for l in open(sys.argv[1]) if l.strip()):
    r = requests.get(URL.format(h), headers={"x-apikey": CHAVE}, timeout=30)
    if r.status_code == 200:
        s = r.json()["data"]["attributes"]["last_analysis_stats"]
        print(f"{h}  malicioso={s['malicious']}  suspeito={s['suspicious']}  limpo={s['undetected']}")
    elif r.status_code == 404:
        print(f"{h}  desconhecido no VT")
    else:
        print(f"{h}  erro HTTP {r.status_code}")
    time.sleep(15)                         # respeita o limite da camada gratuita
```

```bash
export VT_API_KEY='sua_chave'
echo 44d88612fea8a8f36de82e1278abb02f > hashes.txt     # MD5 do arquivo de teste EICAR
python3 vt_hashes.py hashes.txt
```

## 4. Notificar um canal

Em vez de e-mail com senha no script, use um **webhook** (Teams, Slack, Discord, Google Chat). A URL do webhook
também é segredo: guarde em variável de ambiente.

```python
import os
import requests

def notificar(texto: str) -> None:
    requests.post(os.environ["WEBHOOK_URL"], json={"text": texto}, timeout=10).raise_for_status()

notificar("SSH: 203.0.113.7 com 250 falhas na última hora em web01")
```

> Scripts de segurança também precisam de segurança: credenciais em variáveis de ambiente ou num cofre, nada
> de `verify=False` no `requests`, e cuidado com dados de clientes saindo para APIs externas.
{: .prompt-warning }

## Próximos passos

- `pandas` para analisar CSVs grandes exportados do SIEM.
- `python-evtx` para ler arquivos `.evtx` do Windows fora do Windows.
- Bibliotecas oficiais das ferramentas (Wazuh API, Elastic, Splunk SDK, MISP com `pymisp`).
- Juntar os scripts num fluxo de [SOAR](/posts/soar-e-integracoes/).

## Teste seu conhecimento

1. Qual classe do Python facilita contar ocorrências e listar as mais comuns?
2. Por que a chave da API fica numa variável de ambiente?
3. O que faz `ipaddress.ip_address(ip).is_global`?

<details markdown="1">
<summary>Respostas</summary>

1. `collections.Counter`, com o método `most_common()`.
2. Para não vazar a chave quando o script for compartilhado ou versionado no Git.
3. Retorna verdadeiro só para IPs públicos roteáveis, filtrando endereços privados e reservados.

</details>

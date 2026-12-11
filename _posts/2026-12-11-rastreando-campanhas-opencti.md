---
title: "Rastreando campanhas: OpenCTI, MISP, Maltego e enriquecimento em escala"
icone: diagram-project
date: 2026-12-10 21:20:00 -0300
categories: [Blue Team, N3]
tags: [blue team, cti, opencti, misp, maltego, campanhas, enriquecimento]
description: "Como passar de indicadores soltos para campanhas: plataformas de inteligência (OpenCTI e MISP), análise de grafo com Maltego, fontes de pivô (ThreatFox, IntelX, DNS passivo, certificados) e um fluxo de enriquecimento automático."
image:
  path: /assets/img/posts/rastreando-campanhas-opencti.webp
  alt: "Capa: Rastreando campanhas: OpenCTI, MISP, Maltego e enriquecimento em escala"
---

Um IOC isolado responde pouco. Uma **campanha**, que é um conjunto de atividades com o mesmo objetivo,
infraestrutura e técnicas ao longo do tempo, responde muito: quem está mirando o seu setor, como entra, o que
faz depois e o que vem a seguir. O N3 transforma indicadores soltos de incidentes, feeds e relatórios em
campanhas rastreadas, e isso exige ferramentas próprias para guardar relações.

## Plataformas de inteligência

| Ferramenta | Pontos fortes | Quando usar |
|---|---|---|
| **MISP** | Compartilhamento entre organizações, feeds, correlação automática, exportação para o SIEM | Operação diária de IOCs e comunidades (aula de [MISP](/posts/misp-e-relatorio-de-inteligencia/)) |
| **OpenCTI** | Modelo de dados baseado em STIX 2.1 com relações ricas (ator → campanha → malware → técnica → vítima), grafo, conectores prontos | Organizar conhecimento de longo prazo: grupos, campanhas, relatórios |
| **Maltego** | Análise visual de grafos com "transformações" (consultas a fontes externas) | Investigações de pivô: partir de um domínio e descobrir infraestrutura relacionada |

MISP e OpenCTI se complementam: muitos times usam o OpenCTI como base de conhecimento e o MISP como ponte de
compartilhamento, com um conector sincronizando os dois.

### O modelo do OpenCTI

No OpenCTI, tudo é uma entidade STIX ligada por relacionamentos. Um relatório público vira:

```text
Relatório "Campanha de fatura falsa - nov/2026"
  ├── Intrusion Set: Grupo X  ──usa──▶ Malware: LoaderY ──usa──▶ Attack Pattern: T1204.002
  │                            └─mira─▶ Setor: Saneamento / Região: Brasil
  ├── Indicator: domain = contabil-docs[.]com ──indica──▶ Malware: LoaderY
  └── Indicator: ipv4 = 198.51.100.77 ──indica──▶ Malware: LoaderY
```

Com isso você responde em segundos: "que outros malwares esse grupo usa?", "que técnicas aparecem em todas as
campanhas que miram o nosso setor?", "já vimos esse domínio em outro relatório?". Conectores importam
automaticamente o ATT&CK, feeds abertos (abuse.ch, CISA KEV) e relatórios.

## Fontes de pivô

| Fonte | Para que serve |
|---|---|
| **ThreatFox** (abuse.ch) | IOCs de malware enviados pela comunidade, com família e tags |
| **URLhaus** e **MalwareBazaar** | URLs de distribuição e amostras |
| **DNS passivo** (VirusTotal, SecurityTrails, CIRCL) | Histórico de resolução: outros domínios no mesmo IP, outros IPs do mesmo domínio |
| **Certificados** (crt.sh, Censys) | Domínios no mesmo certificado; servidores com o mesmo certificado autoassinado |
| **Shodan / Censys** | Servidores com a mesma "impressão" (banner, JARM, cabeçalhos, título da página) |
| **Intelligence X (IntelX)** | Busca em vazamentos, pastes e arquivos históricos de sites |
| **urlscan.io** | Capturas de páginas: phishing com o mesmo modelo visual, mesmos recursos carregados |

Exemplo de pivô por "impressão" de servidor: um painel de phishing tem um título de página e um *favicon*
específicos. Buscar esse hash de favicon no Shodan revela outros servidores da mesma campanha, muitas vezes antes
de serem usados.

> Pivô gera hipóteses, não conclusões. Hospedagem compartilhada e CDNs ligam coisas sem relação. Registre a
> confiança de cada ligação e procure sempre um segundo pivô independente.
{: .prompt-warning }

## Enriquecimento automático

Enriquecer à mão não escala. Um fluxo típico, implementado com Cortex, OpenCTI ou um script próprio:

1. Indicador chega (do SIEM, do e-mail reportado, de um relatório).
2. Normalizar (minúsculas, remover `[.]` e `hxxp`, validar formato).
3. Consultar fontes em paralelo, **com cache** (o mesmo IP aparece em mil alertas).
4. Calcular um escore com pesos por fonte e idade da informação.
5. Gravar o resultado na plataforma e devolver ao alerta.

```python
import asyncio
import os

import httpx

CACHE = {}

async def threatfox(cli, valor):
    r = await cli.post('https://threatfox-api.abuse.ch/api/v1/',
                       json={'query': 'search_ioc', 'search_term': valor},
                       headers={'Auth-Key': os.environ['ABUSECH_KEY']})
    d = r.json()
    return {'threatfox': [x.get('malware_printable') for x in d.get('data', [])] if d.get('query_status') == 'ok' else []}

async def abuseipdb(cli, ip):
    r = await cli.get('https://api.abuseipdb.com/api/v2/check', params={'ipAddress': ip, 'maxAgeInDays': 90},
                      headers={'Key': os.environ['ABUSEIPDB_KEY'], 'Accept': 'application/json'})
    return {'abuseipdb': r.json()['data']['abuseConfidenceScore']}

async def enriquecer(ip):
    if ip in CACHE:
        return CACHE[ip]
    async with httpx.AsyncClient(timeout=15) as cli:
        partes = await asyncio.gather(threatfox(cli, ip), abuseipdb(cli, ip), return_exceptions=True)
    res = {}
    for p in partes:
        if isinstance(p, dict):
            res.update(p)
    CACHE[ip] = res
    return res

print(asyncio.run(enriquecer('203.0.113.45')))
```

## Da análise à campanha

Quando vários incidentes ou relatórios compartilham elementos, registre a campanha com:

- **nome interno** (não reutilize o nome de um fornecedor se não tiver certeza de que é a mesma atividade);
- período, setores e regiões afetados;
- infraestrutura, ferramentas e técnicas, com a confiança de cada ligação;
- o que ela significa para a empresa e **quais detecções** foram criadas ou testadas.

Revise as campanhas ativas mensalmente: infraestrutura envelhece, técnicas mudam, e a lista de detecções precisa
acompanhar.

## Teste seu conhecimento

1. Qual a diferença de papel entre o MISP e o OpenCTI em um time de CTI?
2. Como um hash de *favicon* pode revelar infraestrutura de phishing?
3. Por que usar cache no enriquecimento automático?

<details markdown="1">
<summary>Respostas</summary>

1. O MISP é forte em operação e compartilhamento de indicadores com outras organizações e ferramentas. O OpenCTI é
   forte em organizar conhecimento com relações (atores, campanhas, malwares, técnicas, vítimas) ao longo do tempo.
2. Kits de phishing reutilizam os mesmos arquivos. Buscando o hash do ícone em serviços como o Shodan, você acha
   outros servidores que servem a mesma página, muitas vezes ainda não usados.
3. Porque o mesmo indicador aparece em muitos alertas, e as APIs têm limite de consultas. O cache economiza cota,
   tempo e evita bloqueios.

</details>

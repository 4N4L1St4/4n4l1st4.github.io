---
title: "MISP e o relatório de inteligência: guardar, compartilhar e comunicar ameaças"
icone: share-nodes
date: 2026-12-10 17:20:00 -0300
categories: [Blue Team, N2]
tags: [blue team, cti, misp, pymisp, relatório, tlp]
description: "Os conceitos do MISP (evento, atributo, objeto, taxonomia, galaxy, warninglist), como alimentar o SIEM com PyMISP e um modelo de mini-relatório de inteligência pronto para usar."
image:
  path: /assets/img/posts/misp-e-relatorio-de-inteligencia.webp
  alt: "Capa: MISP e o relatório de inteligência: guardar, compartilhar e comunicar ameaças"
---

Depois de avaliar indicadores e ler relatórios, o SOC precisa de um lugar para **guardar** o que aprendeu,
**ligar** um caso a outro e **entregar** isso às ferramentas e às pessoas. O **MISP** (*Malware Information
Sharing Platform*) é a plataforma open source mais usada para isso, por CERTs, governos e empresas. A segunda
metade desta aula trata da outra ponta: transformar a análise em um relatório curto que alguém consegue ler e
usar.

## Conceitos do MISP

| Conceito | O que é | Exemplo |
|---|---|---|
| **Evento** | Um "caso": uma campanha, um incidente, um relatório | "Phishing com fatura falsa, dez/2026" |
| **Atributo** | Um dado do evento, com tipo e categoria | `domain`: `contabil-docs.com` |
| **Flag `to_ids`** | Indica se o atributo pode virar detecção automática | Ligada para o domínio de C2, desligada para o IP de uma CDN |
| **Objeto** | Atributos agrupados por modelo | Objeto `file` com nome, tamanho, SHA-256 e imphash |
| **Tag / taxonomia** | Classificação padronizada | `tlp:amber`, `admiralty-scale:source-reliability="b"` |
| **Galaxy / cluster** | Conhecimento de alto nível | Técnica `T1566.001` do ATT&CK, família de malware, grupo |
| **Correlação** | Ligação automática quando o mesmo valor aparece em eventos diferentes | O IP do seu incidente aparece em um evento compartilhado pelo CERT |
| **Sighting** | Registro de "vi isso também", com data | Ajuda a medir se um indicador ainda está ativo |
| **Warninglist** | Listas de valores que **não** devem virar alerta | IPs do Google DNS, domínios do top 1 milhão, faixas privadas |
| **Feed / sincronização** | Receber eventos de fontes e de outras instâncias MISP | Feeds do abuse.ch, comunidade do seu setor |

> As **warninglists** são o que mais evita dor de cabeça: sem elas, alguém registra `8.8.8.8` como IOC e o SIEM
> passa a alertar em todas as máquinas. Deixe-as ativas e respeite o aviso que o MISP mostra no atributo.
{: .prompt-warning }

## Subindo um MISP de laboratório

O projeto mantém imagens Docker oficiais em [github.com/MISP/misp-docker](https://github.com/MISP/misp-docker).
O caminho geral é clonar o repositório, copiar o `template.env` para `.env`, ajustar a URL base e a senha do
administrador e rodar `docker compose up -d`. Depois de entrar:

1. Ative os **feeds** gratuitos (*Sync Actions → Feeds → Load default feed metadata*) e habilite os do abuse.ch e
   da CIRCL.
2. Confira se as **warninglists** e as **taxonomias** `tlp` e `admiralty-scale` estão ativas.
3. Crie uma chave de API para leitura (*Administration → List Auth Keys*), que será usada pelo SIEM.

## Registrando um incidente

Usando o estudo de caso da aula [Avaliar um IOC](/posts/avaliar-reputacao-de-ioc/):

- Evento: "Phishing com anexo .zip/.js - fatura em atraso", `tlp:amber`, nível de ameaça médio, análise
  "concluída".
- Atributos com `to_ids` ligado: o domínio `contabil-docs.com`, o IP `198.51.100.77` e o assunto do e-mail.
- Objeto `file` para o `.js`, com SHA-256 (sem `to_ids` se você acha que o hash muda a cada vítima).
- Galaxy: técnicas T1566.001, T1204.002, T1059.007 e T1071.001.
- Comentário em cada atributo dizendo de onde veio e quando foi visto.

## Levando os IOCs ao SIEM com PyMISP

O SIEM não deve receber "tudo do MISP", e sim os atributos **recentes**, com `to_ids` e fora das warninglists.

```python
import csv
import os

from pymisp import PyMISP

misp = PyMISP('https://misp.exemplo.local', os.environ['MISP_KEY'], ssl=True)

atributos = misp.search(
    controller='attributes',
    type_attribute=['ip-dst', 'domain', 'url', 'sha256'],
    to_ids=True,
    last='30d',                   # só o que foi publicado nos últimos 30 dias
    enforce_warninglist=True,     # descarta valores das warninglists
    pythonify=True,
)

with open('ioc_misp.csv', 'w', newline='') as f:
    w = csv.writer(f)
    w.writerow(['tipo', 'valor', 'evento', 'data'])
    for a in atributos:
        w.writerow([a.type, a.value, a.event_id, a.timestamp.date()])

print(len(atributos), 'indicadores exportados')
```

O CSV vira uma *lookup* no Splunk, uma lista no Wazuh (CDB list) ou um *index* de indicadores no Elastic, cruzada
com os logs de proxy, DNS e EDR. Muitas plataformas também têm integração nativa: o Elastic tem a integração
*Threat Intel* para o MISP, e o Sentinel tem o conector TAXII.

> Indicadores técnicos envelhecem. Defina um **prazo de validade** (por exemplo, 30 dias para IP, 90 para
> domínio) e deixe de usá-los depois disso, a não ser que recebam *sightings* novos.
{: .prompt-tip }

## O mini-relatório de inteligência

Quem decide não vai abrir o MISP. Para a gestão, o time de infraestrutura ou outro SOC, a entrega é um texto
curto. Regras práticas:

- **Comece pela conclusão** (BLUF, *bottom line up front*): o que aconteceu e o que fazer, em duas frases.
- Diga a **confiança** e por quê.
- Separe **fato** de **avaliação** ("observamos" x "avaliamos que").
- Coloque o **TLP** no topo.
- Indicadores em tabela, defangados (`contabil-docs[.]com`, `hxxps://`), para ninguém clicar sem querer.

### Modelo

```markdown
TLP:AMBER · Relatório CTI-2026-041 · 11/12/2026 · Confiança: alta

## Resumo
Campanha de phishing com "fatura em atraso" atingiu 14 usuários em 10/12; uma estação executou o anexo e
estabeleceu C2. A estação foi isolada e não há sinais de movimento lateral. Recomendamos bloquear os
indicadores abaixo e reforçar a orientação aos usuários do financeiro.

## O que aconteceu
- 09:38: e-mail recebido de remetente externo, assunto "Fatura em atraso", anexo .zip.
- 09:41: usuário de WS-0142 abriu o .js contido no zip (wscript.exe).
- 09:42: início de conexões a cada 45 s para 198.51.100[.]77:443.
- 10:05: EDR alertou; estação isolada às 10:12.

## Técnicas (ATT&CK)
T1566.001 Anexo de phishing · T1204.002 Execução pelo usuário · T1059.007 JavaScript · T1071.001 C2 por HTTPS

## Indicadores
| Tipo    | Valor                  | Observação                     |
|---------|------------------------|--------------------------------|
| domínio | contabil-docs[.]com    | Criado em 07/12/2026           |
| IP      | 198.51.100[.]77        | C2; listado no ThreatFox       |
| assunto | "Fatura em atraso"     | Remetentes variam              |

## Avaliação
Avaliamos com confiança alta que se trata de campanha oportunista de um loader comum, sem direcionamento
específico à empresa, com base no volume de vítimas em outras organizações reportado pela comunidade.

## Recomendações
1. Bloquear domínio e IP no proxy e no firewall (feito em 10/12, 10:20).
2. Bloquear anexos .js e .zip contendo .js no gateway de e-mail.
3. Regra de detecção: wscript/cscript executando arquivo de pasta temporária (criada: DET-118).

## Fontes
Telemetria interna (EDR, proxy, e-mail) · ThreatFox · Evento MISP 2841
```

## Teste seu conhecimento

1. Para que serve a flag `to_ids` de um atributo?
2. Por que exportar do MISP só atributos recentes e fora das warninglists?
3. O que significa BLUF e por que usar no relatório?

<details markdown="1">
<summary>Respostas</summary>

1. Indica se o atributo é confiável e específico o bastante para virar detecção ou bloqueio automático. Dados de
   contexto, como o IP de uma CDN, ficam com a flag desligada.
2. Porque indicadores envelhecem e porque as warninglists contêm valores legítimos e muito comuns. Sem esse
   filtro, o SIEM se enche de falsos positivos.
3. *Bottom line up front*: começar pela conclusão e pela recomendação. Quem decide pode ler só o começo e agir.

</details>

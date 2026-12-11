---
title: "Avaliar um IOC: reputação de IP, domínio e hash sem cair em armadilhas"
icone: scale-balanced
date: 2026-12-10 17:10:00 -0300
categories: [Blue Team, N2]
tags: [blue team, cti, ioc, virustotal, abuseipdb, enriquecimento]
description: "Um roteiro para dar um veredito sobre um indicador: o que olhar em um IP, um domínio e um hash, como ler o VirusTotal, consultas por API e um estudo de caso do alerta ao relatório."
image:
  path: /assets/img/posts/avaliar-reputacao-de-ioc.webp
  alt: "Capa: Avaliar um IOC: reputação de IP, domínio e hash sem cair em armadilhas"
---

"O IP está no AbuseIPDB, então é malicioso" e "zero detecções no VirusTotal, então é limpo" são as duas
conclusões erradas mais comuns no SOC. Reputação é **um** dado, e envelhece rápido. Avaliar um indicador é juntar
reputação, contexto técnico e o que aconteceu **no seu ambiente**, e chegar a um veredito com nível de confiança.

## O roteiro em quatro passos

1. **Olhe para dentro primeiro.** Quem falou com esse IP ou domínio? Quando, quantas vezes, com que processo?
   O hash existe em mais alguma máquina? Isso define o tamanho do problema antes de qualquer consulta externa.
2. **Enriqueça.** Reputação, dono da infraestrutura, idade, histórico, relações.
3. **Contextualize.** O indicador combina com o comportamento visto? Um IP de scanner que só tocou o firewall é
   diferente de um IP que recebeu um upload de 2 GB.
4. **Dê o veredito e a confiança.** Malicioso, suspeito, benigno ou inconclusivo, com confiança alta, média ou
   baixa e o porquê.

## Avaliando um IP

| Pergunta | Onde ver | Armadilha |
|---|---|---|
| De quem é? (ASN, provedor) | `whois`, RDAP, ipinfo.io | IP de nuvem ou CDN é **compartilhado**: hoje é C2, amanhã é o site de um cliente |
| Está em listas? | AbuseIPDB, Spamhaus, abuse.ch | Denúncias de força bruta SSH não dizem nada sobre um IP que baixou um arquivo |
| É ruído da internet? | GreyNoise | Scanner em massa que bate em todo mundo: baixa prioridade se nada passou |
| É um C2 conhecido? | ThreatFox, Feodo Tracker, relatórios | Listas de C2 envelhecem em dias |
| O que ele expõe? | Shodan, Censys | Certificado autoassinado, painel de C2 conhecido, porta incomum |

```bash
# dono e bloco do IP
whois 203.0.113.45 | grep -iE 'orgname|netname|country|cidr'

# reputação no AbuseIPDB (precisa de chave gratuita)
curl -sG https://api.abuseipdb.com/api/v2/check \
  --data-urlencode "ipAddress=203.0.113.45" -d maxAgeInDays=90 \
  -H "Key: $ABUSEIPDB_KEY" -H "Accept: application/json" |
  jq '.data | {abuseConfidenceScore, totalReports, isp, usageType, lastReportedAt}'
```

O `abuseConfidenceScore` vai de 0 a 100. Olhe junto o `lastReportedAt` (está ativo agora?) e o `usageType`
(*Data Center/Web Hosting* é comum para infraestrutura de ataque, mas também para tudo o mais).

## Avaliando um domínio

| Sinal | Por que importa | Como ver |
|---|---|---|
| Idade | Domínios de phishing e C2 costumam ter dias ou semanas | WHOIS/RDAP (`creation date`) |
| Parecido com uma marca | Typosquatting: `micros0ft-login.com` | Olho, dnstwist |
| Nome aleatório | Gerado por algoritmo (DGA): `xk3jq9a7lmp.info` | Entropia do nome |
| Histórico de IPs | Muitos IPs em pouco tempo (*fast flux*) ou IP compartilhado com outros domínios ruins | DNS passivo (VirusTotal, SecurityTrails) |
| Certificados | Quando foi criado o primeiro certificado, outros nomes no mesmo certificado | crt.sh |
| Categoria | Proxies classificam domínios novos como "não categorizado" | Console do proxy, URLhaus |

```bash
# data de criação via RDAP
curl -s https://rdap.org/domain/example.com | jq -r '.events[] | select(.eventAction=="registration") | .eventDate'

# registros atuais
dig +short A example.com
dig +short MX example.com

# certificados já emitidos para o domínio
curl -s "https://crt.sh/?q=example.com&output=json" | jq -r '.[].name_value' | sort -u | head
```

> Ao investigar um domínio suspeito, **não abra no navegador** da sua máquina. Use o histórico do proxy, as
> consultas acima, um serviço de sandbox de URL (urlscan.io, com a opção de varredura privada) ou uma máquina
> isolada.
{: .prompt-warning }

## Avaliando um hash

1. **Use SHA-256.** MD5 e SHA-1 ainda aparecem em relatórios, mas têm colisões conhecidas.
2. **Consulte, não envie.** Pesquise o hash. Só envie o arquivo se tiver certeza de que ele não contém dados da
   empresa, pois a amostra fica disponível para assinantes do serviço.
3. **Hash desconhecido não é sinônimo de limpo.** Malware feito sob medida, ou recompilado, tem hash novo.
4. **Hashes de semelhança** ajudam a achar variantes: `imphash` (tabela de importações do executável), `ssdeep`
   e `TLSH` (conteúdo parecido).

```bash
sha256sum amostra.bin

# relatório do arquivo no VirusTotal (API v3)
curl -s -H "x-apikey: $VT_API_KEY" \
  https://www.virustotal.com/api/v3/files/<sha256> |
  jq '.data.attributes | {last_analysis_stats, meaningful_name, first_submission_date, type_description, popular_threat_classification}'
```

### Lendo o VirusTotal sem se enganar

- **Taxa de detecção:** 3 de 70 não é "quase limpo". Veja **quais** motores detectaram e com que nome. Detecções
  genéricas e heurísticas (`Generic`, `ML`, `Heur`) de motores pouco conhecidos pesam menos.
- **Primeira submissão:** um arquivo visto pela primeira vez ontem e que está na sua rede hoje é sinal forte.
- **Nome e tipo:** um `.pdf` que na verdade é `Win32 EXE` já diz muito.
- **Assinatura digital:** assinado por uma empresa conhecida e válido reduz a suspeita, mas certificados roubados
  existem.
- **Comportamento e relações:** domínios contactados, arquivos soltos, processos criados. Isso vira novos
  indicadores para caçar.
- **Comunidade:** comentários e votos ajudam, mas não são prova.

## Veredito e confiança

| Veredito | Quando usar |
|---|---|
| **Malicioso** | Evidência técnica clara (amostra analisada, C2 confirmado, comportamento malicioso no seu ambiente) |
| **Suspeito** | Vários sinais fracos apontam na mesma direção; merece contenção ou monitoramento |
| **Benigno** | Explicação legítima confirmada (dono do serviço, mudança aprovada, software conhecido) |
| **Inconclusivo** | Faltam dados; diga quais e como obtê-los |

A confiança vem da **qualidade e da independência das fontes**: três feeds que copiam a mesma lista valem por
uma fonte.

## Estudo de caso

**Alerta:** o proxy registrou `WS-0142` baixando `fatura_0923.zip` de `contabil-docs[.]com`.

1. **Interno:** só essa estação acessou o domínio, às 09:41, logo depois de um e-mail com o assunto "Fatura em
   atraso" recebido por 14 pessoas. O EDR mostra `wscript.exe` executando `fatura_0923.js` extraído do zip e,
   em seguida, uma conexão para `198.51.100.77:443` a cada 45 segundos.
2. **Domínio:** criado há 3 dias, registro com privacidade, certificado emitido no mesmo dia, sem categoria no
   proxy.
3. **IP:** provedor de VPS; não aparece no AbuseIPDB, mas está no ThreatFox como C2 de um loader conhecido,
   reportado há 2 dias.
4. **Hash do `.js`:** desconhecido no VirusTotal (normal para scripts gerados por vítima). O comportamento
   basta.
5. **ATT&CK:** T1566.001 (anexo), T1204.002 (usuário executou), T1059.007 (JavaScript), T1071.001 (C2 por HTTPS).
6. **Veredito:** malicioso, confiança alta, porque o comportamento foi observado no endpoint e há confirmação
   independente do C2.
7. **Ações:** isolar `WS-0142`; bloquear o domínio e o IP; buscar o e-mail nas outras 13 caixas e removê-lo;
   caçar `wscript.exe` executando `.js` de pastas temporárias em todo o parque; registrar os indicadores no
   [MISP](/posts/misp-e-relatorio-de-inteligencia/) com `TLP:AMBER`.

Repare que a reputação ajudou, mas foi o contexto interno que permitiu a conclusão.

## Teste seu conhecimento

1. Um IP de uma grande nuvem pública aparece com 90 de score no AbuseIPDB por força bruta SSH. Ele recebeu uma
   requisição HTTPS de um servidor seu. O que você conclui?
2. Por que um hash sem nenhuma detecção no VirusTotal não prova que o arquivo é limpo?
3. Três feeds diferentes marcam o mesmo domínio. Isso significa confiança alta?

<details markdown="1">
<summary>Respostas</summary>

1. Nada ainda. IPs de nuvem são compartilhados e reutilizados, e a denúncia é de outro tipo de atividade. É
   preciso olhar o domínio acessado, o processo que fez a conexão, o volume e o horário.
2. Porque malware novo, feito sob medida ou recompilado tem hash nunca visto. Além disso, muitos motores só
   detectam após a análise comportamental. Ausência de detecção é falta de dado, não prova.
3. Não necessariamente. Se os três copiam a mesma fonte, é uma única evidência repetida. A confiança vem de
   fontes independentes e, principalmente, do que foi observado no seu ambiente.

</details>

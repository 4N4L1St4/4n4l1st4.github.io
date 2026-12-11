---
title: "Laboratório de SOC em casa com Security Onion"
icone: server
date: 2026-12-11 09:30:00 -0300
categories: [Blue Team, N1]
tags: [blue team, laboratório, security onion, zeek, suricata, elastic]
description: "Como montar um laboratório de monitoramento com Security Onion, gerar tráfego e eventos de teste e treinar investigação como num SOC real."
image:
  path: /assets/img/posts/laboratorio-soc-security-onion.webp
  alt: "Capa: Laboratório de SOC em casa com Security Onion"
---

Ler sobre SOC ajuda; **operar** um ajuda muito mais. O **Security Onion** é uma distribuição Linux gratuita que
junta numa instalação só as peças de um SOC: sensores de rede, coleta de logs, busca, dashboards e gestão de casos.

## O que vem dentro

| Componente | Função |
|---|---|
| **Suricata** | IDS: gera alertas a partir de assinaturas no tráfego |
| **Zeek** | Gera logs ricos de rede (conexões, DNS, HTTP, TLS, arquivos) |
| **Stenographer** | Guarda os pacotes completos (PCAP) para consulta posterior |
| **Elastic Agent** | Coleta logs de endpoints Windows/Linux (com Sysmon, por exemplo) |
| **Elasticsearch** | Armazena e indexa tudo |
| **SOC (interface web)** | Alertas, *Hunt*, dashboards, PCAP e **Cases** (gestão de incidentes) |

## Requisitos para laboratório

- Modo **Evaluation** ou **Standalone** (tudo numa VM só).
- No mínimo **4 vCPUs, 16 GB de RAM e 200 GB de disco** para rodar com folga. Com menos, até sobe, mas fica lento.
  Confira os requisitos da versão atual na [documentação oficial](https://docs.securityonion.net/).
- **Duas placas de rede**: uma de **gerência** (para acessar a interface web) e uma de **monitoramento**, sem IP,
  em modo promíscuo, recebendo o tráfego das outras VMs.

```text
   [ VM Windows + Sysmon ]   [ VM Kali (atacante) ]
              │                       │
              └──────── rede interna do hipervisor ────────┐
                                                           │ (placa de monitoramento, modo promíscuo)
                                               [ Security Onion ] ── placa de gerência ── seu navegador
```

## Instalação resumida

1. Baixe a ISO em [securityonion.net](https://securityonion.net/) e **confira o hash/assinatura** publicados.
2. Crie a VM com as duas placas de rede. No VirtualBox, a de monitoramento fica em *Rede interna* com *Modo
   promíscuo: Permitir tudo*.
3. Instale pela ISO e rode o assistente (`so-setup`) após o primeiro boot: escolha **EVAL** ou **STANDALONE**,
   indique qual interface é de gerência e qual é de monitoramento, crie o usuário administrador.
4. Libere o acesso à interface web para o seu IP: `sudo so-allow`.
5. Acesse `https://IP_DE_GERENCIA` e confira se os dashboards começam a receber dados.

> Tire um **snapshot** da VM logo após a instalação. Se algo quebrar durante os testes, você volta em segundos.
{: .prompt-tip }

## Gerando eventos para treinar

Tudo isto **só no laboratório**, entre as suas VMs:

| O que fazer | Comando (na VM indicada) | O que deve aparecer |
|---|---|---|
| Alerta de teste do IDS | `curl http://testmynids.org/uid/index.html` (qualquer VM) | Alerta Suricata "GPL ATTACK_RESPONSE id check returned root" |
| Varredura de portas | `nmap -sS -p 1-1000 IP_DO_WINDOWS` (Kali) | Logs `conn` do Zeek com muitas conexões rejeitadas |
| Força bruta SSH | `hydra -l teste -P lista.txt ssh://IP_LINUX` (Kali, contra VM de teste) | Muitas conexões curtas na porta 22 |
| Técnicas no Windows | [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam) (VM Windows) | Eventos Sysmon das técnicas executadas |
| Tráfego de malware real | Repetir um PCAP: `sudo so-import-pcap arquivo.pcap` (Security Onion) | Alertas e logs Zeek do PCAP importado |

O `so-import-pcap` é o recurso mais útil para estudar: importe PCAPs de treino do
[malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/) e investigue como se fosse um
incidente real, sem executar malware nenhum.

## Rotina de estudo sugerida

1. Abra **Alerts**, escolha um alerta e pivote para **Hunt** pelo IP de origem.
2. Veja os logs do Zeek desse IP: quais domínios consultou (`dns`), quais URLs acessou (`http`), que certificados viu (`ssl`).
3. Abra o **PCAP** da conexão e confirme no próprio pacote.
4. Registre tudo num **Case**: linha do tempo, IOCs, conclusão.
5. Escreva o que mudaria nas defesas: essa é a parte que mais desenvolve o analista.

## Alternativas

- **Wazuh** (SIEM/XDR open source), mais focado em endpoints. As regras da aba [Detecção](/deteccao/) foram testadas nele.
- **Elastic Stack** puro, montando as peças você mesmo.
- **Splunk** com licença gratuita de desenvolvedor (volume diário limitado).

## Teste seu conhecimento

1. Por que a placa de monitoramento do Security Onion fica sem endereço IP?
2. Qual a diferença entre o que o Suricata e o Zeek produzem?
3. Como estudar tráfego de malware real sem executar malware?

<details markdown="1">
<summary>Respostas</summary>

1. Porque ela só escuta o tráfego (modo promíscuo). Sem IP, não participa da rede e fica mais difícil de ser atacada.
2. O Suricata gera **alertas** por assinatura; o Zeek gera **logs** detalhados de tudo o que trafega, com ou sem alerta.
3. Importando PCAPs de treino com `so-import-pcap` e investigando os logs e alertas gerados.

</details>

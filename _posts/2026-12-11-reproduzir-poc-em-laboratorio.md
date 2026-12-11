---
title: "Reproduzir um PoC público em laboratório com segurança: origem, revisão, isolamento e detecção"
icone: vial
date: 2026-12-11 09:10:00 -0300
categories: [Purple Team, N2]
tags: [purple team, poc, cve, laboratório, log4shell, detecção, gestão de vulnerabilidades]
description: "Como o Purple Team usa provas de conceito publicadas: escolher fontes confiáveis, revisar o código antes de executar (PoCs falsos com malware existem), reproduzir contra a versão vulnerável isolada, capturar a telemetria, escrever a detecção e validar a correção."
image:
  path: /assets/img/posts/reproduzir-poc-em-laboratorio.webp
  alt: "Capa: Reproduzir um PoC público em laboratório com segurança: origem, revisão, isolamento e detecção"
---

Quando uma vulnerabilidade importante é divulgada, logo aparecem **provas de conceito** (PoC) públicas. Para o
Purple Team, o PoC é uma ferramenta de defesa: reproduzi-lo em laboratório mostra **o que a falha permite, que
rastro a exploração deixa e se a correção ou mitigação funciona**. O trabalho não é criar o exploit, é usar com
responsabilidade o que já foi publicado.

## Passo 1: entender a vulnerabilidade antes do código

Leia primeiro:

- o **aviso do fabricante** (versões afetadas, condições, correção, mitigações);
- a **descrição da CVE** e, se houver, a análise técnica de quem descobriu;
- a entrada no **KEV** e alertas de CTI (está sendo explorada? por quem?).

Responda: quais versões e configurações são afetadas? Exige autenticação? O que o atacante obtém (execução de
código, leitura de arquivos, desvio de autenticação)? Isso define o que testar.

## Passo 2: escolher o PoC com cuidado

> **PoCs falsos existem.** Pesquisadores já documentaram centenas de repositórios que se dizem PoC de CVEs famosas
> e, na verdade, instalam malware em quem executa, justamente mirando profissionais de segurança. Nunca execute um
> PoC sem ler o código.
{: .prompt-danger }

Prefira, em ordem:

1. módulos e templates de **projetos mantidos** e revisados pela comunidade (templates do nuclei, módulos de
   frameworks conhecidos, ambientes do Vulhub com instruções);
2. o PoC publicado **por quem descobriu** a falha ou por empresas de pesquisa reconhecidas;
3. repositórios desconhecidos só depois de revisão cuidadosa.

### O que procurar na revisão

| Sinal de alerta | Por quê |
|---|---|
| Código ofuscado, Base64 ou hexadecimal longos sem explicação | Pode esconder uma carga maliciosa |
| Download de binários ou scripts adicionais | O "PoC" pode buscar malware |
| Dependências estranhas ou com nome parecido com pacotes conhecidos | *Typosquatting* em gerenciadores de pacotes |
| Exige rodar como root ou administrador sem motivo | Mais estrago se for malicioso |
| Conta recém-criada, muitas estrelas de uma vez | Reputação fabricada |

Mesmo revisado, execute o PoC **apenas na máquina do operador dentro do laboratório isolado**.

## Passo 3: reproduzir contra a versão vulnerável

1. Suba a **versão afetada** no laboratório (Vulhub ou instalação manual da versão antiga, aula de
   [laboratório](/posts/laboratorio-purple-team/)).
2. Ative toda a telemetria: logs da aplicação, do servidor web, Sysmon ou auditd no host, **captura de rede**
   (`tcpdump -w poc.pcap`) e o SIEM.
3. Anote o horário e execute o PoC com a ação mais inofensiva possível (por exemplo, criar um arquivo de marcação
   ou executar `id`/`whoami`), nunca algo destrutivo.
4. Confirme o resultado e restaure o snapshot.

## Passo 4: extrair a detecção

Com a telemetria em mãos, procure os sinais em cada camada. Exemplo com uma falha conhecida, a **Log4Shell**
(CVE-2021-44228), em que a aplicação registrava em log um texto controlado pelo atacante e acabava buscando código
remoto:

| Camada | Sinal observado no laboratório |
|---|---|
| Requisição HTTP | Cabeçalhos ou parâmetros contendo `${jndi:` (e variações ofuscadas como `${lower:j}`) |
| Rede | Servidor da aplicação abrindo conexão **de saída** para LDAP (389, 1389) ou RMI em IP externo |
| Processo | Processo Java gerando `sh`, `bash`, `cmd.exe` ou `powershell.exe` |
| Arquivos | Classes Java ou scripts baixados em diretórios temporários |

Cada sinal vira uma regra com fidelidade diferente:

- **padrão na requisição**: bom para medir tentativas, gera muitos alertas de varreduras em massa;
- **conexão de saída anômala do servidor**: alta fidelidade (servidores de aplicação raramente fazem isso);
- **processo filho de shell a partir do Java**: alta fidelidade, indica exploração bem-sucedida.

Prefira as regras de comportamento pós-exploração: elas pegam também falhas futuras parecidas, não só esta CVE.

## Passo 5: validar a correção e as mitigações

- Aplique a correção no laboratório e **rode o PoC de novo**: deve falhar.
- Teste a **mitigação temporária** recomendada (regra de WAF, parâmetro de configuração, bloqueio de saída): o PoC
  original e **variações** são bloqueados?
- Documente o que funcionou para orientar a correção em produção.

## Passo 6: registrar

Um registro curto por CVE alimenta a gestão de vulnerabilidades:

```text
CVE: CVE-2021-44228 (Log4Shell)        Data do teste: 2026-12-11
Afeta nossa configuração? Sim, versões 2.0 a 2.14.1 com lookups habilitados
Fonte do PoC: ambiente do Vulhub, revisado
Resultado: execução de código como o usuário do serviço
Detecção: regra de saída LDAP do servidor (alertou), Java gerando shell (alertou), padrão HTTP (registrado)
Mitigação temporária testada: bloqueio de saída no firewall - impediu a busca do código remoto
Correção testada: atualização da biblioteca - PoC falhou após atualizar
Recomendação: corrigir em 72 h os 4 sistemas expostos; manter regras ativas
```

## Teste seu conhecimento

1. Por que nunca executar um PoC sem ler o código?
2. Por que preferir regras de comportamento pós-exploração às de padrão de requisição?
3. O que fazer depois de aplicar a correção no laboratório?

<details markdown="1">
<summary>Respostas</summary>

1. Porque existem PoCs falsos que instalam malware em quem executa, mirando justamente profissionais de segurança.
2. Porque têm alta fidelidade (indicam exploração bem-sucedida), geram menos ruído e detectam também falhas futuras
   que levam ao mesmo comportamento.
3. Executar o PoC novamente (e variações) para confirmar que a exploração deixou de funcionar, e registrar o
   resultado.

</details>

---
title: "Conduzindo um incidente: escopo, decisões de contenção e comunicação"
icone: user-tie
date: 2026-12-10 17:40:00 -0300
categories: [Blue Team, N2]
tags: [blue team, resposta a incidentes, contenção, edr, comunicação]
description: "O papel do N2 quando o alerta vira incidente: papéis na sala de crise, classificação de severidade, como definir o escopo, quando conter e quando observar, as ações de contenção por tipo de ataque e a comunicação."
image:
  path: /assets/img/posts/conduzindo-um-incidente.webp
  alt: "Capa: Conduzindo um incidente: escopo, decisões de contenção e comunicação"
---

No N1 você viu o [ciclo de resposta a incidentes do NIST](/posts/resposta-a-incidentes/) e como escrever
[playbooks](/posts/playbooks-de-resposta/). O N2 vive a parte difícil: decidir **sob pressão e com informação
incompleta**. Isolar agora ou esperar para entender? Desabilitar a conta do diretor? Avisar quem? Esta aula
trata dessas decisões.

## Papéis na sala de crise

Mesmo em um time pequeno, separe as funções. Uma pessoa fazendo tudo esquece metade.

| Papel | Responsabilidade |
|---|---|
| **Coordenador do incidente** | Decide, prioriza, define o ritmo das reuniões. Não investiga. |
| **Líder técnico** | Distribui as frentes de análise e consolida os achados |
| **Analistas** | Investigam frentes específicas (endpoint, rede, identidade, nuvem) |
| **Escriba** | Mantém a linha do tempo e o registro de decisões, com horário e autor |
| **Comunicação** | Fala com gestores, jurídico, imprensa e, se for o caso, ANPD e clientes |
| **Donos dos sistemas** | Executam ações na infraestrutura (desligar serviço, restaurar backup) |

O registro de decisões é o que salva o time depois: "14:32 - coordenador decidiu isolar SRV-FS01 apesar do
impacto no faturamento, porque havia cifragem em andamento".

## Classificação de severidade

Defina antes, em tabela, para ninguém discutir isso no meio da crise. Um exemplo:

| Severidade | Critério | Exemplos | Resposta |
|---|---|---|---|
| **SEV1 - Crítica** | Impacto em andamento em sistema crítico ou dados sensíveis | Ransomware cifrando, exfiltração confirmada, domínio comprometido | Sala de crise imediata, 24×7 |
| **SEV2 - Alta** | Comprometimento confirmado com potencial de expansão | Servidor com C2 ativo, conta admin usada pelo atacante | Equipe dedicada no mesmo dia |
| **SEV3 - Média** | Comprometimento contido em um ativo comum | Estação com malware isolada pelo EDR | Tratamento no turno |
| **SEV4 - Baixa** | Tentativa sem sucesso ou impacto mínimo | Phishing reportado e não clicado | Fila normal |

A severidade **muda** conforme a investigação avança. Reavalie a cada reunião.

## Definindo o escopo

Escopo é responder: **quais máquinas, contas e dados o atacante tocou?** Conter sem conhecer o escopo é como
tirar uma cabeça da hidra: o atacante continua nas outras máquinas e percebe que foi descoberto.

Para cada indicador confirmado, pergunte onde mais ele aparece:

| Achado | Pergunta de escopo | Onde buscar |
|---|---|---|
| Hash do malware | Em que outras máquinas este arquivo existe ou rodou? | EDR, Sysmon 1 e 11 |
| IP ou domínio de C2 | Quem mais se conectou a ele? | Proxy, DNS, firewall, Sysmon 3 e 22 |
| Conta comprometida | Onde ela fez logon e o que fez? | 4624/4625/4648 nos DCs, VPN, Entra ID |
| Técnica de persistência | Existe a mesma tarefa ou serviço em outras máquinas? | 4698, 7045, consulta ao vivo (Velociraptor) |
| Ferramenta do atacante | Rclone, AnyDesk ou PsExec apareceram em outro lugar? | EDR, inventário de software |

Repita até a lista parar de crescer. Só então ataque a contenção de uma vez.

## Conter agora ou observar?

| Situação | Decisão | Por quê |
|---|---|---|
| Cifragem, destruição ou exfiltração **em andamento** | **Conter já** | O dano cresce a cada minuto |
| Conta privilegiada em uso pelo atacante | **Conter já** | Ele pode criar persistência em todo o domínio |
| Malware em uma estação, sem sinal de movimento lateral | Conter já | Risco baixo de alertar o atacante |
| C2 ativo, escopo ainda desconhecido, sem dano visível | **Observar por pouco tempo**, com monitoramento reforçado | Descobrir as outras máquinas antes de o atacante trocar de infraestrutura |
| Atacante sofisticado com vários pontos de entrada | Planejar uma contenção **simultânea** | Conter um ponto de cada vez avisa o atacante |

> Observar é uma decisão do **coordenador**, registrada e com prazo, nunca do analista sozinho. Se o risco
> aumentar (dados saindo, conta admin usada), a contenção é imediata.
{: .prompt-warning }

## Ações de contenção por tipo de ataque

| Ataque | Contenção de curto prazo | Contenção de longo prazo |
|---|---|---|
| Malware em estação | Isolar pelo EDR (mantém a conexão com o console) | Reimagem; procurar o vetor de entrada |
| Conta de usuário comprometida | Desabilitar, revogar sessões e tokens, redefinir senha, revisar MFA | Revisar regras de caixa de correio, aplicativos OAuth autorizados |
| Conta privilegiada ou de serviço | Desabilitar ou trocar a senha; mapear dependências antes | Tier model, contas separadas para administração |
| Domínio do AD comprometido (DCSync, Golden Ticket) | Trocar a senha da conta `krbtgt` **duas vezes**, com intervalo maior que a validade dos tickets | Reconstrução planejada; revisão de todos os privilégios |
| Ransomware | Isolar segmentos, bloquear SMB entre estações, desligar compartilhamentos, proteger os backups | Restaurar de backup limpo e testado |
| Web shell em servidor | Bloquear o caminho no WAF, remover do balanceador | Corrigir a falha explorada, reconstruir o servidor |
| C2 | Bloquear domínio e IP no proxy, DNS e firewall | Caçar outros canais (o atacante costuma ter mais de um) |

Antes de cada ação, pergunte: **isso destrói evidência?** Desligar a máquina apaga a memória. Reimagem apaga o
disco. Colete primeiro o que for volátil (veja a aula de
[coleta de evidências](/posts/coleta-de-evidencias-kape-velociraptor/)).

### Contenção pelo EDR

Quase todo EDR oferece as mesmas ações. Use-as na ordem certa:

1. **Coletar** um pacote de triagem (processos, conexões, artefatos) e, se possível, a memória.
2. **Isolar** o host: ele só fala com o console do EDR.
3. **Encerrar** processos maliciosos e colocar arquivos em **quarentena**.
4. **Bloquear** hashes em todo o parque.
5. Usar o **shell remoto** do EDR para coletas extras, com cuidado: tudo que você roda também altera o sistema.

## Comunicação

- **Ritmo fixo:** atualização a cada 1, 2 ou 4 horas, conforme a severidade, mesmo que seja "sem novidade".
- **Formato:** situação atual, o que mudou, próximos passos, decisões necessárias.
- **Canal seguro:** se o atacante pode estar no e-mail ou no chat da empresa, use um canal alternativo
  combinado antes (telefone, grupo fora do domínio).
- **Obrigações legais:** incidentes com dados pessoais podem exigir comunicação à **ANPD** e aos titulares. O
  jurídico e o encarregado (DPO) entram cedo.

Modelo de atualização:

```text
[SEV2] Incidente 2026-034 - atualização 3 - 11/12 16:00
Situação: C2 confirmado em 2 servidores (SRV-APP02, SRV-APP05). Sem evidência de exfiltração até agora.
Mudanças: SRV-APP05 identificado pelo mesmo domínio de C2 às 15:20. Ambos isolados às 15:45.
Próximos passos: varredura do hash em todo o parque (previsão 17:00); análise do acesso inicial.
Decisões necessárias: autorizar a parada do sistema de pedidos por 2 h para a reimagem (dono: TI Aplicações).
Próxima atualização: 18:00.
```

## Teste seu conhecimento

1. Por que conter uma máquina de cada vez pode ser pior do que esperar e conter todas juntas?
2. Por que a senha da `krbtgt` precisa ser trocada duas vezes?
3. Quem decide observar o atacante em vez de conter, e com que condição?

<details markdown="1">
<summary>Respostas</summary>

1. Porque o atacante percebe que foi descoberto e reage: troca a infraestrutura de C2, cria persistência nova,
   acelera a cifragem ou a exfiltração. Uma contenção simultânea, depois de conhecer o escopo, corta todos os
   acessos de uma vez.
2. O AD guarda a senha atual e a anterior da `krbtgt` para validar tickets. Trocar só uma vez deixa os tickets
   forjados com a senha antiga ainda válidos. A segunda troca, depois do tempo de vida dos tickets, invalida tudo.
3. O coordenador do incidente, registrando a decisão com prazo e critério de interrupção. Se houver dano em
   andamento ou uso de conta privilegiada, a contenção é imediata.

</details>

---
title: "Validar exposição sem causar dano: verificações não destrutivas com nuclei e scanners"
icone: magnifying-glass-chart
date: 2026-12-11 09:20:00 -0300
categories: [Purple Team, N2]
tags: [purple team, nuclei, gestão de vulnerabilidades, verificação, produção, scanner]
description: "Como confirmar em produção se um sistema está vulnerável sem explorá-lo: verificação de versão, checagens seguras com templates do nuclei, controle de velocidade e de templates intrusivos, autorização e o que o SOC deve ver."
image:
  path: /assets/img/posts/validar-exposicao-sem-dano.webp
  alt: "Capa: Validar exposição sem causar dano: verificações não destrutivas com nuclei e scanners"
---

O laboratório mostra o que a falha faz. Em **produção**, a pergunta é outra: **quais dos nossos sistemas estão
vulneráveis agora?** E a resposta precisa vir sem derrubar serviço, sem alterar dados e sem executar código nos
servidores. É aqui que entram as verificações não destrutivas.

## Níveis de verificação

| Nível | Como | Risco | Confiança |
|---|---|---|---|
| 1. Inventário | Versão instalada segundo agente, CMDB ou scanner autenticado | Nenhum | Média (versão pode ser corrigida por *backport*) |
| 2. Banner e versão remota | Resposta do serviço, cabeçalhos, página de versão | Muito baixo | Média |
| 3. **Checagem segura** | Requisição que provoca uma resposta característica da falha, sem efeito colateral | Baixo | Alta |
| 4. Exploração controlada | Executar o PoC com ação inofensiva | Médio a alto | Muito alta |

Em produção, fique nos níveis 1 a 3. O nível 4 só com autorização específica, janela combinada, dono do sistema
ciente e plano de reversão; normalmente ele é feito no laboratório.

## nuclei: checagens por template

O **nuclei** (ProjectDiscovery) executa *templates* YAML que descrevem a requisição e o que caracteriza a falha na
resposta. A comunidade publica templates para milhares de CVEs, muitas vezes no mesmo dia da divulgação.

```bash
# atualizar a base de templates
nuclei -update-templates

# checar uma CVE específica em uma lista de alvos autorizados
nuclei -l alvos.txt -id CVE-2024-3400 -rl 10 -o resultado-cve.txt

# checar todas as CVEs do KEV, só severidade alta e crítica, sem templates intrusivos ou de negação de serviço
nuclei -l alvos.txt -tags kev -severity critical,high -etags intrusive,dos -rl 10 -jsonl -o kev.jsonl
```

| Opção | Para quê |
|---|---|
| `-rl 10` | Limita a 10 requisições por segundo: não sobrecarrega o serviço |
| `-etags intrusive,dos` | **Exclui** templates que alteram estado ou podem derrubar o serviço |
| `-id`, `-tags`, `-severity` | Restringe ao que interessa, em vez de rodar milhares de templates |
| `-jsonl` | Saída estruturada para importar na plataforma de vulnerabilidades |

> Leia o template antes de usar em produção, como faria com um PoC. Veja o que ele envia e o que considera
> "vulnerável". Templates da comunidade passam por revisão, mas o responsável pelo teste é você.
{: .prompt-warning }

### Anatomia de um template

Um template simplificado que verifica a **versão exposta** em uma página (nível 2), sem nada intrusivo:

{% raw %}
```yaml
id: exemplo-versao-painel

info:
  name: Painel Exemplo - versão vulnerável exposta
  author: 4n4l1st4
  severity: high
  tags: exemplo,versao

http:
  - method: GET
    path:
      - "{{BaseURL}}/api/version"
    matchers-condition: and
    matchers:
      - type: status
        status: [200]
      - type: regex
        part: body
        regex:
          - '"version":"(1\.[0-4]\.[0-9]+)"'
```
{% endraw %}

Escrever templates próprios assim é útil para produtos internos ou pouco comuns que a comunidade não cobre.

## Scanners de vulnerabilidade

Os scanners comerciais e o OpenVAS também classificam suas verificações. Em produção:

- prefira varredura **autenticada** (lê versões por dentro, sem tocar nos serviços);
- desative verificações marcadas como perigosas ou de negação de serviço;
- respeite janelas de manutenção para equipamentos frágeis (impressoras, sistemas industriais, equipamentos
  médicos), que podem travar até com varreduras simples.

## Autorização e coordenação

Antes de qualquer verificação ativa em produção:

1. **Autorização por escrito** com escopo (IPs, domínios), datas e horários.
2. **Dono do sistema** informado e com contato disponível durante o teste.
3. **SOC informado** do IP de origem e da janela, a menos que o objetivo seja testar a detecção (com um
   coordenador ciente).
4. **Plano de parada:** como interromper imediatamente se algo der errado.

Para sistemas de terceiros (nuvem, SaaS, serviços gerenciados), confira a política de testes do provedor.

## O que o SOC deve ver

Uma verificação em massa é parecida com o que atacantes fazem após a divulgação de uma CVE. É um ótimo teste:

- o **WAF** registrou ou bloqueou as requisições dos templates?
- o **IDS** identificou as assinaturas das CVEs?
- a regra de [varredura de diretórios](/deteccao/waf-varredura-de-diretorios/) disparou?
- o *user-agent* da ferramenta aparece nos logs? (Ferramentas permitem alterá-lo; atacantes também alteram, por
  isso não dependa só dele.)

## Do resultado à ação

- Vulnerável confirmado → entra na fila de correção com o prazo da política (aula de
  [ciclo de vulnerabilidades](/posts/ciclo-de-gestao-de-vulnerabilidades/)).
- Não vulnerável, mas versão afetada → investigar (*backport*, configuração que mitiga) e documentar.
- Depois da correção → **repetir a mesma verificação** para confirmar.

## Teste seu conhecimento

1. Por que a versão instalada nem sempre confirma a vulnerabilidade?
2. Para que servem as opções `-rl` e `-etags intrusive,dos` no nuclei?
3. Por que a verificação em massa também é um bom teste para o SOC?

<details markdown="1">
<summary>Respostas</summary>

1. Porque distribuições e fabricantes às vezes aplicam a correção sem mudar o número principal da versão
   (*backport*), ou a falha depende de uma configuração que pode estar desativada.
2. `-rl` limita a velocidade das requisições para não sobrecarregar o serviço; `-etags` exclui templates que
   alteram estado ou podem causar indisponibilidade.
3. Porque reproduz o que atacantes fazem logo após a divulgação de uma CVE. O WAF, o IDS e as regras do SIEM devem
   registrar ou alertar a atividade.

</details>

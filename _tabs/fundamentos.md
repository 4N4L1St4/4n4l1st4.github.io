---
# layout padrão: 'page'
icon: fas fa-book-open
order: 1
title: Fundamentos
---

Segurança da informação não é só "segurança". Antes de detectar um ataque é preciso entender
como redes, sistemas, protocolos e normas funcionam **quando tudo está normal**.
Esta trilha reúne essa base, na ordem sugerida de estudo.

> Os posts desta aba também aparecem na categoria **Fundamentos** e na tag `fundamentos`.
{: .prompt-tip }

{% assign posts_fund = site.posts | where_exp: "p", "p.categories[0] == 'Fundamentos'" | sort: "date" %}
{% assign grupos = posts_fund | group_by_exp: "p", "p.categories[1]" %}

{% for g in grupos %}
## {{ g.name | default: "Geral" }}

{% for p in g.items %}
1. [{{ p.title }}]({{ p.url | relative_url }}) — {{ p.description }}
{% endfor %}
{% endfor %}

---
icon: fas fa-route
order: 1
title: Trilha
---

{% include trilha-estilo.html %}

Os posts deste blog formam uma **trilha de estudos**, do básico ao avançado. Comece pelo
Nível 0 e siga a numeração: cada aula parte do que a anterior ensinou.

> Marque as aulas que já estudou. O progresso fica salvo **só no seu navegador**, sem cadastro.
{: .prompt-tip }

{% include trilha-mapa.html %}

{% for n in site.data.trilha %}
{% include trilha-aulas.html n=n %}
{% if aulas.size > 0 %}
{% capture urls %}{% for a in aulas %}{{ a.url | relative_url }} {% endfor %}{% endcapture %}
<h2 id="{{ n.id }}" style="--cor:{{ n.cor }}"><i class="{{ n.icone }} me-2" style="color:{{ n.cor }}"></i>{{ n.nivel }} · {{ n.nome }}</h2>
<div data-aulas="{{ urls }}" style="--cor:{{ n.cor }}">
<div class="barra"><span></span></div>
<div class="barra-txt"><span class="barra-n">0</span> de {{ aulas.size }} concluídas</div>
<ol class="lista-aulas">
{% for a in aulas %}
<li data-aula="{{ a.url | relative_url }}">
<span class="num">{{ forloop.index }}</span>
<div class="flex-grow-1"><a href="{{ a.url | relative_url }}">{{ a.title }}</a><span class="desc">{{ a.description }}</span></div>
<input type="checkbox" title="Marcar como concluída" aria-label="Marcar como concluída" onchange="Trilha.set('{{ a.url | relative_url }}', this.checked)">
</li>
{% endfor %}
</ol>
</div>
{% endif %}
{% endfor %}

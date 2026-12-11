---
# layout padrão: 'page'
icon: fas fa-shield-halved
order: 2
title: Detecção
---

Regras de detecção organizadas por **plataforma** e **fonte de log**. Cada regra traz o que ela
detecta, um exemplo de regra para o **Wazuh** e a ação recomendada quando o alerta disparar.

> **Em revisão.** As regras estão sendo revisadas uma a uma. Antes de usar em produção, ajuste os IDs
> para a faixa de regras customizadas do Wazuh (100000–120000), confira o `if_sid` da sua versão e
> teste com o `wazuh-logtest`.
{: .prompt-warning }

{% assign regras = site.data.deteccao %}
{% assign plataformas = regras | group_by: "plataforma" %}

<div class="mb-4">
  <input id="filtro-regras" type="search" class="form-control"
         placeholder="Filtrar regras (ex.: powershell, lateral, 4625, exfiltração)…"
         aria-label="Filtrar regras">
  <small class="text-muted"><span id="contador-regras">{{ regras.size }}</span> regras</small>
</div>

**Plataformas:**
{% for p in plataformas %}[{{ p.name }} ({{ p.size }})](#{{ p.name | slugify }}){% unless forloop.last %} · {% endunless %}{% endfor %}

{% for p in plataformas %}
## {{ p.name }}
{: #{{ p.name | slugify }} }

{% assign fontes = p.items | group_by: "fonte" %}
{% for f in fontes %}
### {{ f.name }} ({{ f.size }})

<div class="regras">
{% for r in f.items %}
<details class="regra mb-2">
  <summary><strong>{{ r.nome }}</strong> <span class="badge bg-secondary">{{ r.categoria }}</span></summary>
  <p class="mt-2">{{ r.descricao | markdownify | remove: '<p>' | remove: '</p>' }}</p>
  <pre class="highlight"><code>{{ r.wazuh | xml_escape }}</code></pre>
  <p><strong>Ação recomendada:</strong> {{ r.acao }}</p>
</details>
{% endfor %}
</div>
{% endfor %}
{% endfor %}

<script>
  (function () {
    var campo = document.getElementById('filtro-regras');
    var contador = document.getElementById('contador-regras');
    var regras = document.querySelectorAll('details.regra');
    campo.addEventListener('input', function () {
      var termo = campo.value.trim().toLowerCase();
      var visiveis = 0;
      regras.forEach(function (r) {
        var ok = !termo || r.textContent.toLowerCase().indexOf(termo) !== -1;
        r.style.display = ok ? '' : 'none';
        if (ok) visiveis++;
      });
      contador.textContent = visiveis;
    });
  })();
</script>

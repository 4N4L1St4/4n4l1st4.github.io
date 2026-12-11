---
# layout padrão: 'page'
icon: fas fa-shield-halved
order: 2
title: Detecção
---

Regras de detecção escritas e testadas aqui no blog, organizadas por **plataforma**. Cada regra tem página
própria com:

- **o que detecta** e por que isso importa;
- **qual log** precisa estar habilitado (e como habilitar);
- a regra em **Sigma**, que converte para qualquer SIEM, e em **Wazuh**;
- **como testar**, com o comando exato e o resultado esperado;
- falsos positivos e o que fazer quando o alerta disparar.

{% assign regras = site.regras %}
{% assign plataformas = regras | group_by: "plataforma" | sort: "name" %}

<div class="mb-4">
  <input id="filtro-regras" type="search" class="form-control"
         placeholder="Filtrar (ex.: powershell, kerberos, T1110, produção)…" aria-label="Filtrar regras">
  <small class="text-muted"><span id="contador-regras">{{ regras.size }}</span> regras</small>
</div>

**Plataformas:**
{% for p in plataformas %}[{{ p.name }} ({{ p.size }})](#{{ p.name | slugify }}){% unless forloop.last %} · {% endunless %}{% endfor %}

**Onde testar:**
<span class="badge bg-success">Produção</span> seguro em produção ·
<span class="badge bg-warning text-dark">Homologação</span> só em ambiente de homologação ·
<span class="badge bg-danger">Laboratório</span> só em laboratório isolado

{% for p in plataformas %}
## {{ p.name }}
{: #{{ p.name | slugify }} }

<div class="table-responsive">
<table class="table regras">
  <thead><tr><th>Regra</th><th>Tática</th><th>MITRE</th><th>Severidade</th><th>Teste</th></tr></thead>
  <tbody>
  {% assign itens = p.items | sort: "title" %}
  {% for r in itens %}
    {% case r.teste %}
      {% when "Produção" %}{% assign cor = "bg-success" %}
      {% when "Homologação" %}{% assign cor = "bg-warning text-dark" %}
      {% else %}{% assign cor = "bg-danger" %}
    {% endcase %}
    <tr class="regra" data-busca="{{ r.title | downcase }} {{ r.resumo | downcase }} {{ r.tatica | downcase }} {{ r.mitre | join: ' ' | downcase }} {{ r.fonte | downcase }} {{ r.teste | downcase }}">
      <td><a href="{{ r.url | relative_url }}">{{ r.title }}</a><br><small class="text-muted">{{ r.resumo }}</small></td>
      <td>{{ r.tatica }}</td>
      <td>{% for m in r.mitre %}<a href="https://attack.mitre.org/techniques/{{ m | replace: '.', '/' }}/">{{ m }}</a>{% unless forloop.last %}<br>{% endunless %}{% endfor %}</td>
      <td>{{ r.severidade }}</td>
      <td><span class="badge {{ cor }}">{{ r.teste }}</span></td>
    </tr>
  {% endfor %}
  </tbody>
</table>
</div>
{% endfor %}

## Como estas regras foram validadas

- **Sigma:** todas passam no `sigma check` (sigma-cli 4) e convertem sem erro para Splunk.
- **Wazuh:** todas foram carregadas num Wazuh 4.14 e testadas com eventos de exemplo, incluindo casos
  **negativos** (eventos parecidos que **não** devem disparar). Foram 44 casos de teste, todos aprovados.

Antes de usar no seu ambiente:

1. Os IDs usam a faixa **100110–100721**, dentro da faixa reservada para regras customizadas do Wazuh
   (100000–120000). Confira se não colidem com regras que você já tem.
2. Copie a regra para `/var/ossec/etc/rules/local_rules.xml` (ou um arquivo próprio na mesma pasta) e
   reinicie o manager: `systemctl restart wazuh-manager`.
3. Valide com o `/var/ossec/bin/wazuh-logtest` usando um evento real do seu ambiente.
4. Depois faça o teste descrito na página da regra, gerando o evento de verdade.

> **Caminhos do Windows no Wazuh:** o decoder de eventos do Windows **duplica as barras invertidas**
> (`C:\\Windows\\System32`). Por isso as regras usam `\\\\` nas expressões para casar com uma barra do
> caminho original.
{: .prompt-info }

Para converter uma regra Sigma para o seu SIEM:

```bash
pip install sigma-cli
sigma plugin install splunk        # ou elasticsearch, microsoft365defender, qradar...
sigma convert -t splunk -p splunk_windows regra.yml
```

<script>
  (function () {
    var campo = document.getElementById('filtro-regras');
    var contador = document.getElementById('contador-regras');
    var linhas = document.querySelectorAll('tr.regra');
    campo.addEventListener('input', function () {
      var termo = campo.value.trim().toLowerCase();
      var visiveis = 0;
      linhas.forEach(function (l) {
        var ok = !termo || l.getAttribute('data-busca').indexOf(termo) !== -1;
        l.style.display = ok ? '' : 'none';
        if (ok) visiveis++;
      });
      contador.textContent = visiveis;
    });
  })();
</script>

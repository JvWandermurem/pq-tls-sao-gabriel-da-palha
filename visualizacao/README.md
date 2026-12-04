# Visualização — TLS pós-quântico em São Gabriel da Palha (ES)

Relatório interativo em página única (React + Vite) sobre o suporte a criptografia
pós-quântica (ML-KEM) no TLS dos sites de organizações públicas e privadas do município:

1. **Proteção pós-quântica** — situação PQ por setor, grupo negociado, “suporta × negocia”, e-mail (SMTP/STARTTLS) e grupos PQ aceitos;
2. **Criptografia e hash** — versões, suítes, cifra simétrica, hash, chave e assinatura do certificado, validade;
3. **Higiene passiva** — DMARC, qualificador do SPF, DKIM/MTA-STS/TLS-RPT/DNSSEC, provedores de e-mail e DNS, cabeçalhos HTTP, IPv6, software exposto;
4. **Manutenção, privacidade e exposição** — CAs no Certificate Transparency, CMS e bibliotecas desatualizadas, rastreadores × política de privacidade (LGPD), cookies, titular do registro (RDAP), idade do site (Wayback); vencimento do registro e exposição de rede **só agregados por faixa e setor**;
5. **Hospedagem** — concentração por provedor/ASN cruzada com a situação PQ;
6. **Mapa e domínios** — mapa da cidade (OpenStreetMap) com os domínios testados sobre todos os estabelecimentos ativos, e tabela.

**Base das estatísticas.** Só se afirma que um domínio é de uma organização do município com fonte
validada (`validacao`): por padrão, números e mapa usam apenas domínios **confirmados** e **prováveis**.
Um controle visível inclui os **não confirmados**; **descartados** nunca entram nas contas e só aparecem
na tabela, escolhendo “Descartado” no filtro de validação. Arquivos sem `validacao` são exibidos com
um aviso, contando todos os domínios.

Interações: clicar numa barra ou segmento filtra mapa e tabela ao mesmo tempo (filtro cruzado, com
“chips” removíveis no topo); passar o cursor numa linha destaca o ponto no mapa e vice-versa; clicar
abre o painel lateral com todos os campos. As animações respeitam `prefers-reduced-motion`.

## Uso

Requer Node.js 20 ou superior.

```bash
npm install                     # instala as dependências (uma vez)
npm run dev                     # servidor de desenvolvimento em http://localhost:5173
npm run build                   # gera a versão estática em dist/
npm run preview                 # serve dist/ localmente para conferir o build
node scripts/gerar_exemplo.mjs  # regenera os arquivos de exemplo (dados fictícios)
```

`dist/` é estático e usa caminhos relativos: pode ser publicado em qualquer pasta de um servidor web.
Abrir `dist/index.html` direto do disco (`file://`) não funciona, porque o navegador bloqueia o
carregamento dos JSON; use `npm run preview` ou outro servidor. O mapa precisa de acesso à internet
para baixar os blocos de `tile.openstreetmap.org` (atribuição exibida no mapa e nas notas).

Para capturas de tela, `?tema=claro` ou `?tema=escuro` na URL força o tema sem gravar preferência.

## Dados

| Arquivo em `public/` | Origem | Obrigatório |
|---|---|---|
| `resultados.json` | **gerado por `../04_montar_resultados.py`** (a partir da saída do `pqscan`) | sim (senão usa o exemplo) |
| `empresas_mapa.json` | pontos anônimos de todos os estabelecimentos ativos (sem nome nem CNPJ) | não — sem ele a camada de contexto some |
| `resultados.exemplo.json`, `empresas_mapa.exemplo.json` | `scripts/gerar_exemplo.mjs`, dados **fictícios** | — |

- Sem `resultados.json`, a página usa o exemplo e mostra no topo a faixa
  “DADOS DE EXEMPLO — rode o scanner para ver os resultados reais”. Só os domínios da prefeitura,
  câmara, NFS-e, Portal da Transparência e IPREV são reais; os demais são inventados (`*.example`)
  e todos os resultados de TLS, e-mail, HTTP e localização do exemplo são fictícios.
- `empresas_mapa.exemplo.json` só é usado junto com os resultados de exemplo: com resultados reais e
  sem `empresas_mapa.json`, a camada de estabelecimentos fica oculta (nunca mistura real com fictício).
- O botão **“Abrir outro JSON”** carrega qualquer arquivo no formato de `resultados.json`.

### Formato de `resultados.json`

Objeto com `gerado_em`, `municipio`, `ponto_de_medicao` (`descricao`, `openssl`,
`interceptacao_detectada`), `metodologia` e a lista `dominios`. Cada domínio traz `dominio`,
`host_testado`, `entidade` (razão social), `nome_fantasia`, `cnpj`, `setor`
(`publico|privado|terceiro_setor|desconhecido`), `categoria`, `cnae`, `fontes`, `dns`, `hospedagem`,
`site`, `tls` e os blocos opcionais:

```json
"localizacao": {"lat": -19.02, "lon": -40.53, "endereco": "Rua X, 123 - Centro", "bairro": "CENTRO",
                "precisao": "endereco|rua|bairro|municipio"},
"passivo": {
  "dns":  {"mx": [], "provedor_email": null, "spf": null, "dmarc": null, "dmarc_politica": "none|quarantine|reject|null",
           "caa": [], "ns": [], "provedor_dns": null, "ipv6": false},
  "http": {"server": null, "x_powered_by": null, "hsts": false, "csp": false, "x_frame_options": false,
           "x_content_type_options": false, "referrer_policy": false, "alpn": "h2|http/1.1|null"},
  "email_tls": [{"mx": "mx1.exemplo", "starttls": true, "pq_suporta": true, "grupo_negociado": "X25519MLKEM768",
                 "versao": "TLSv1.3", "cifra": "TLS_AES_256_GCM_SHA384", "erro": null}]
},
"validacao": {"status": "confirmado|provavel|nao_confirmado|descartado", "pontuacao": 85,
              "evidencias": [{"tipo": "rdap_titular_cnpj", "detalhe": "…", "peso": 40}]},
"enriquecimento": {"ct": {…}, "pagina": {…}, "rdap": {…}, "internetdb": {…}, "reputacao": {…}, "wayback": {…}, "erros": []}
```

`passivo.dns` também aceita `dnssec`, `mta_sts`, `tls_rpt`, `dkim_seletores` e `spf_qualificador`
(`-all|~all|?all|+all`). Tipos de evidência de validação: `rdap_titular_cnpj`, `pagina_cita_cnpj`,
`pagina_cita_municipio`, `pagina_cita_nome`, `link_portal_oficial`, `dominio_oficial_gov`, `email_cnpj`,
`dominio_compartilhado`, `fornecedor_compartilhado` (os dois últimos com peso negativo). Qualquer bloco
de `enriquecimento` pode ser `null`; a figura correspondente indica a falta.

`empresas_mapa.json`: `{"gerado_em": "...", "total": 5321, "pontos": [{"lat": …, "lon": …, "setor": "privado",
"cnae_secao": "G", "tem_site": false, "precisao": "rua"}]}`.

## Como os números são calculados

- **HTTPS válido**: `tls.status == "ok"`. `interceptado`, `falha`, `sem_https` e `sem_dns` ficam fora
  das estatísticas de criptografia.
- **Suporta PQ**: `tls.pq.suporta == true` (handshake em que o cliente ofereceu só grupos PQ/híbridos);
  `null` aparece como “indeterminado”.
- **Negocia PQ**: `tls.pq.grupo_negociado` contém `MLKEM` ou `Kyber` (cliente oferece PQ primeiro e
  clássicos depois, como no artigo de referência).
- Nomes de grupo equivalentes são unificados (`x25519` → `X25519`, `prime256v1`/`P-256` → `secp256r1`).
- Marcados como fracos: TLS 1.0/1.1, SHA-1/MD5, CBC/3DES/RC4, suítes sem ECDHE/DHE, RSA ≤ 1024,
  certificados expirados ou com cadeia inválida, DMARC ausente ou `none`, SPF ausente, PHP < 8.1,
  Apache < 2.4, nginx < 1.20, IIS < 10.
- **Localização imprecisa** (`rua`, `bairro`, `municipio`): o marcador é deslocado por um valor fixo
  derivado do CNPJ (até ~45 m, ~220 m e ~650 m) para não empilhar; a dica do ponto informa a precisão.
- Interceptação (`ponto_de_medicao.interceptacao_detectada` ou status `interceptado`) gera um alerta.
- **E-mail**: cada MX é classificado em PQ, clássico, sem STARTTLS ou indeterminado. Erro de rede na
  porta 25 (bloqueio, tempo esgotado, inalcançável) conta como **indeterminado**, não como falha do servidor.
  Por domínio: “PQ em todos os MX”, “PQ em parte”, “só clássico”, “STARTTLS ausente” (se algum MX conclusivo
  não oferece STARTTLS) ou indeterminado.
- **SPF**: `-all` é o esperado; `~all` e `?all` são fracos; `+all` é crítico.
- **Ética de divulgação**: portas expostas e CVEs (InternetDB) e o vencimento do registro (RDAP) aparecem só
  em agregados (por faixa e por setor); setores
  com menos de 5 domínios são unidos em “Outros” e, se ainda pequenos, suprimidos. Nada disso é listado por
  domínio nem no painel de detalhe, nem pode ser usado como filtro. De listas de reputação mostra-se só o total.

## Capturas

Telas em `../docs/prints/`, geradas com Edge headless sobre os dados reais da coleta de 4/12/2026.

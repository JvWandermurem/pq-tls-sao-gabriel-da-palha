# Visualização — TLS pós-quântico em São Gabriel da Palha (ES)

Página única (React + Vite, sem bibliotecas de gráficos) que apresenta o levantamento de
suporte a criptografia pós-quântica (ML-KEM) no TLS dos sites de organizações públicas e
privadas do município: proteção PQ por setor, grupos negociados, versões, cifras, hash,
certificados, hospedagem/ASN e uma tabela filtrável com todos os domínios.

## Uso

Requer Node.js 20 ou superior.

```bash
npm install      # instala as dependências (uma vez)
npm run dev      # servidor de desenvolvimento em http://localhost:5173
npm run build    # gera a versão estática em dist/
npm run preview  # serve dist/ localmente para conferir o build
```

O conteúdo de `dist/` é estático e usa caminhos relativos: pode ser publicado em qualquer
pasta de um servidor web. Abrir `dist/index.html` direto do disco (`file://`) não funciona,
porque o navegador bloqueia o carregamento do JSON; use `npm run preview` ou outro servidor.

## Dados

- `public/resultados.json` — resultados reais, **gerados por `../03_scan_pqtls.py`**.
  Depois de rodar o scanner, recarregue a página (no `npm run dev`) ou rode `npm run build` de novo.
- `public/resultados.exemplo.json` — arquivo de exemplo com dados de TLS **fictícios**, usado
  automaticamente quando `resultados.json` não existe. Nesse caso a página mostra no topo a faixa
  “DADOS DE EXEMPLO”. Só os domínios da prefeitura, da câmara, da NFS-e, do Portal da
  Transparência e do IPREV são reais; todos os outros são inventados (`*.example`).
- O botão **“Abrir outro JSON…”** carrega qualquer arquivo no mesmo formato sem copiá-lo para `public/`.

O formato esperado é o de `resultados.exemplo.json`: um objeto com `gerado_em`, `municipio`,
`ponto_de_medicao`, `metodologia` e a lista `dominios` (um objeto por domínio com `dns`,
`hospedagem`, `site` e `tls`). O campo opcional `nome_fantasia` (texto ou `null`) aparece na
tabela como “razão social (nome fantasia)”; `entidade` é a razão social.

## Como os números são calculados

- **Com HTTPS válido**: `tls.status == "ok"`. Domínios `interceptado`, `falha`, `sem_https` e
  `sem_dns` ficam fora das estatísticas de criptografia.
- **Suporte PQ**: `tls.pq.suporta == true` (handshake em que o cliente ofereceu só grupos
  PQ/híbridos). Percentual sobre os domínios com HTTPS válido.
- **Negocia PQ**: `tls.pq.grupo_negociado` contém `MLKEM` ou `Kyber` (cliente oferece PQ primeiro
  e clássicos depois, como no artigo de referência).
- Nomes de grupo equivalentes são unificados (`x25519` → `X25519`, `prime256v1`/`P-256` → `secp256r1`).
- Se `ponto_de_medicao.interceptacao_detectada` for `true` ou algum domínio tiver status
  `interceptado`, a página exibe um alerta: quem respondeu foi um proxy de inspeção TLS, não o servidor real.

# TLS pós-quântico em São Gabriel da Palha (ES)

Levantamento de quanto as organizações públicas e privadas de **São Gabriel da Palha (ES)** já protegem suas conexões
com **criptografia pós-quântica** (ML-KEM) no TLS, além de outros indicadores de segurança coletados de forma passiva.

> **Contexto:** este repositório foi feito como **atividade de uma disciplina da faculdade**. É um exercício acadêmico de
> medição de internet, inspirado no artigo *Measuring Post-Quantum TLS Adoption in Brazil* (Ccana & Scheid, ERRC 2026),
> que mediu os 10 mil domínios `.br` mais acessados. Aqui a pergunta é a mesma, mas aplicada a um único município do
> interior: em vez de uma lista de popularidade, o ponto de partida é o cadastro de empresas e órgãos da cidade.

![Visão geral do relatório](docs/prints/01-visao-geral-claro.png)

*Prints com os **dados reais** da coleta de 4 de dezembro de 2026. A medição foi feita de uma rede corporativa com proxy
de inspeção TLS, então o HTTPS da maioria dos sites aparece como interceptado (fora das estatísticas); o TLS do e-mail
(porta 25), o DNS e as fontes públicas são medições diretas. Veja [Limitações](#limitações).*

## Perguntas

1. Os sites das organizações da cidade **suportam** troca de chaves pós-quântica (X25519MLKEM768 e afins)?
2. O que eles **negociam** na prática quando o cliente oferece grupos pós-quânticos e clássicos (a medida do artigo)?
3. E o **e-mail**: os servidores MX fazem STARTTLS com grupos pós-quânticos?
4. Que versões de TLS, cifras, hashes e certificados são usados?
5. Como está a higiene básica (SPF, DMARC, DNSSEC, cabeçalhos HTTP, softwares desatualizados), sem nenhuma varredura
   ativa além de um handshake e uma requisição à página inicial?

## Como funciona

| Passo | Arquivo | O que faz |
|---|---|---|
| 1 | `01_cnpj_municipio.py` | Baixa a base aberta do CNPJ (Receita Federal) e filtra os estabelecimentos **ativos** do município (código TOM 5693), com razão social, natureza jurídica, CNAE, endereço e e-mail. |
| 2 | `02_descobrir_dominios.py` | Descobre domínios pelo **e-mail do CNPJ**, pelos links dos **portais da Prefeitura e da Câmara**, pelo **OpenStreetMap**, pelo **crt.sh** (opcional) e por uma lista de sementes conferida à mão (`sementes.csv`). Descarta webmail, erros de digitação (`gmaail.com`, `hotimail.com`...), redes sociais e plataformas genéricas. |
| 3 | `03_geocodificar.py` | Geocodifica os endereços pelo Nominatim (OpenStreetMap), com cache e 1 requisição por segundo. |
| 4 | `pqscan/` (Rust) | Scanner paralelo: DNS, sondas TLS com o OpenSSL 3.5+, STARTTLS no e-mail, cabeçalhos HTTP e registros DNS de segurança. |
| 5 | `05_validar_e_enriquecer.py` | **Valida a quem pertence cada domínio** e acrescenta Certificate Transparency, impressão digital da página inicial, RDAP, InternetDB, reputação e Wayback Machine. |
| 6 | `04_montar_resultados.py` | Junta tudo no JSON lido pela visualização, aplicando as regras de privacidade. |
| 7 | `visualizacao/` (React) | Relatório interativo com mapa da cidade, filtros cruzados e painel de detalhe. |

### Medição pós-quântica

O scanner faz, para cada domínio, testes que **não medem a mesma coisa**:

- **Negocia** (como no artigo): o cliente oferece ML-KEM puros, híbridos e depois clássicos; registra-se o grupo escolhido.
- **Suporta**: o cliente oferece **só** grupos pós-quânticos/híbridos em TLS 1.3. Se o handshake completa, o servidor
  suporta PQ, mesmo que prefira um grupo clássico quando pode escolher. O artigo aponta essa limitação; aqui ela é
  medida.
- Cada grupo PQ é testado sozinho, para listar todos os aceitos; TLS 1.0, 1.1, 1.2 e 1.3 são testados um a um.
- No e-mail, o mesmo teste é feito com STARTTLS na porta 25 dos dois MX de maior prioridade.

### Validação de titularidade

Um domínio só é apresentado como "da cidade" com evidência. Muitas empresas cadastram no CNPJ o e-mail do contador,
do provedor de internet ou de um serviço nacional, então **o e-mail sozinho é evidência fraca**. Cada domínio recebe:

- **confirmado**: pelo menos uma evidência forte e independente, como o titular no RDAP do Registro.br com o mesmo CNPJ,
  a página citando o CNPJ, ou um link a partir do portal oficial;
- **provável**: indícios sem confirmação forte, ou plataforma de fornecedor (o TLS medido é o do fornecedor);
- **não confirmado**: só indícios fracos, ou organização de fora com apenas uma filial/agência no município (bancos,
  cooperativas de crédito, operadoras), cujo domínio não é infraestrutura local;
- **descartado**: evidência forte contra, por exemplo um domínio de e-mail compartilhado por vários CNPJs.

As estatísticas e o mapa usam só confirmados e prováveis; as evidências de cada domínio aparecem no painel de detalhe.

### Coleta passiva

- **DNS:** MX e provedor de e-mail, SPF e seu qualificador (`-all`, `~all`, `+all`), DMARC e política, CAA, NS e
  provedor de DNS, DNSSEC, MTA-STS, TLS-RPT, DKIM nos seletores mais comuns e IPv6.
- **HTTP:** redirecionamento para HTTPS, HSTS, CSP e outros cabeçalhos de segurança, servidor e linguagem expostos e
  HTTP/2.
- **Página inicial** (uma única requisição, como um navegador): CMS e versão, bibliotecas JavaScript desatualizadas,
  rastreadores de terceiros, flags de cookies, conteúdo misto, `security.txt` e política de privacidade.
- **Fontes públicas:** Certificate Transparency (crt.sh), RDAP do Registro.br, Shodan InternetDB, listas de phishing e
  Wayback Machine.
- **Hospedagem:** ASN e provedor de cada IP.

## Como rodar

Requisitos: Python 3.11+ (`requests`, `beautifulsoup4`, `truststore`), Rust, **OpenSSL 3.5 ou mais novo** no PATH (é a
versão que traz ML-KEM) e Node 20+ para a visualização.

```bash
python 01_cnpj_municipio.py                 # base do CNPJ (~7 GB de download; cache por arquivo)
python 02_descobrir_dominios.py             # dados/dominios.csv  (--crtsh para buscar subdomínios)
python 03_geocodificar.py --so-com-dominio  # primeiro quem tem domínio...
python 03_geocodificar.py                   # ...depois todos os estabelecimentos

cd pqscan
cargo run --release -- --entrada ../dados/dominios.csv --saida ../dados/resultados_scan.json \
    --ponto "descrição da rede de medição" --exigir-rede-limpa
cd ..

python 05_validar_e_enriquecer.py           # validação de titularidade e enriquecimento
python 04_montar_resultados.py              # gera visualizacao/public/resultados.json

cd visualizacao && npm install && npm run dev
```

Sem `resultados.json`, a visualização abre os dados de exemplo e avisa no topo.

## Ética e privacidade

- Nada de varredura de portas ou de vulnerabilidades: só handshakes TLS, consultas DNS, uma requisição à página
  inicial e consultas a bases públicas, com limites de taxa e cache.
- Os dados brutos do CNPJ ficam fora do repositório (`dados/` está no `.gitignore`): a base inclui e-mails e, no caso de
  MEIs, nomes de pessoas com CPF. No JSON publicado, CPFs são removidos dos nomes e e-mails nunca aparecem (nem os do
  DMARC).
- Portas expostas, CVEs, reputação e vencimento de domínios aparecem **só agregados**, nunca por organização nomeada,
  e grupos com menos de 5 domínios são suprimidos.

## Limitações

- **Proxy de inspeção TLS:** numa rede corporativa com proxy (Netskope, Zscaler...), quem responde ao handshake HTTPS é o
  proxy, não o site. O scanner detecta isso pela cadeia de certificados e por um servidor de referência, e marca esses
  domínios como `interceptado`, fora das estatísticas de TLS. Para medir o HTTPS de todos os sites é preciso rodar o
  `pqscan` numa rede sem inspeção TLS (`--exigir-rede-limpa` aborta caso contrário). DNS, e-mail (porta 25) e as fontes
  públicas não são afetados.
- A porta 25 é bloqueada em muitas redes residenciais; nesses casos o TLS do e-mail fica indeterminado.
- DKIM só é testado nos seletores mais comuns: não encontrar não prova ausência.
- O crt.sh é lento e instável; o bloco de Certificate Transparency pode vir parcial.
- O retrato é de um momento: base do CNPJ de novembro de 2026 e coleta em dezembro de 2026.

## Visualização

| | |
|---|---|
| ![Proteção pós-quântica](docs/prints/04-protecao-pos-quantica-claro.png) | ![Mapa e tabela](docs/prints/10-mapa-tabela-escuro.png) |
| ![Filtro cruzado](docs/prints/08-filtro-cruzado-mapa-tabela-claro.png) | ![Painel de detalhe](docs/prints/09-painel-detalhe-claro.png) |

Todos os prints (dados reais, claro/escuro e celular) estão em [`docs/prints/`](docs/prints/).

## Referências

- CCANA, J. J.; SCHEID, E. J. *Measuring Post-Quantum TLS Adoption in Brazil*. 23ª Escola Regional de Redes de
  Computadores (ERRC 2026), Santa Maria – RS.
- KWIATKOWSKI, K. et al. *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*. RFC 10024.
- NIST. *FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard*. 2024.
- Receita Federal do Brasil. Dados abertos do CNPJ.
- Dados de mapa © colaboradores do OpenStreetMap (ODbL).

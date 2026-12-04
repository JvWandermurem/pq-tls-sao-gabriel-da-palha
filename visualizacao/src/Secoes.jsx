import {
  SETORES, contar, distribuicaoPQ, agruparPor, fmtPct, ehGrupoPQ, ehFraco, ehVersaoLegada,
  faixaValidade, ORDEM_VALIDADE, normalizarGrupo,
} from './dados.js';
import { ListaBarras, BarraEmpilhada, Legenda, LEGENDA_PQ, segmentosPQ } from './graficos.jsx';

const n = (x) => x.toLocaleString('pt-BR');

function Cartao({ titulo, subtitulo, children, largo = false, id }) {
  return (
    <article className={`cartao ${largo ? 'largo' : ''}`} id={id}>
      <header>
        <h3>{titulo}</h3>
        {subtitulo && <p className="subtitulo">{subtitulo}</p>}
      </header>
      {children}
    </article>
  );
}

// ---------------- KPIs ----------------

export function Indicadores({ dominios }) {
  const total = dominios.length;
  const ok = dominios.filter((d) => d._okTls);
  const pq = ok.filter((d) => d._suporta === true).length;
  const negociaPQ = ok.filter((d) => d._negociaPQ === true).length;
  const tls13 = ok.filter((d) => d.tls?.versao === 'TLSv1.3').length;
  const pub = dominios.filter((d) => d._setor === 'publico');
  const priv = dominios.filter((d) => d._setor === 'privado');
  const outros = total - pub.length - priv.length;
  const pqDe = (lista) => {
    const okL = lista.filter((d) => d._okTls);
    return fmtPct(okL.filter((d) => d._suporta === true).length, okL.length);
  };

  return (
    <section className="kpis" aria-label="Indicadores principais">
      <div className="kpi">
        <span className="kpi-rotulo">Domínios mapeados</span>
        <span className="kpi-valor">{n(total)}</span>
        <span className="kpi-nota">{n(pub.length)} públicos · {n(priv.length)} privados{outros ? ` · ${n(outros)} outros` : ''}</span>
      </div>
      <div className="kpi">
        <span className="kpi-rotulo">Com HTTPS válido</span>
        <span className="kpi-valor">{n(ok.length)}</span>
        <span className="kpi-nota">{fmtPct(ok.length, total)} dos mapeados</span>
      </div>
      <div className="kpi destaque-pq">
        <span className="kpi-rotulo">Com suporte PQ</span>
        <span className="kpi-valor">{fmtPct(pq, ok.length)}</span>
        <span className="kpi-nota">{n(pq)} de {n(ok.length)} com HTTPS · aceitam handshake só com grupos PQ</span>
      </div>
      <div className="kpi">
        <span className="kpi-rotulo">Negociam PQ</span>
        <span className="kpi-valor">{fmtPct(negociaPQ, ok.length)}</span>
        <span className="kpi-nota">{n(negociaPQ)} escolhem grupo híbrido/PQ quando o cliente oferece ambos</span>
      </div>
      <div className="kpi">
        <span className="kpi-rotulo">TLS 1.3</span>
        <span className="kpi-valor">{fmtPct(tls13, ok.length)}</span>
        <span className="kpi-nota">{n(tls13)} de {n(ok.length)} com HTTPS</span>
      </div>
      <div className="kpi">
        <span className="kpi-rotulo">Públicos × privados (PQ)</span>
        <span className="kpi-valor kpi-par">
          <span>{pqDe(pub)}</span>
          <span className="kpi-sep">×</span>
          <span>{pqDe(priv)}</span>
        </span>
        <span className="kpi-nota">suporte PQ entre os com HTTPS: públicos × privados</span>
      </div>
    </section>
  );
}

// ---------------- Proteção pós-quântica ----------------

export function SecaoPQ({ dominios }) {
  const ok = dominios.filter((d) => d._okTls);
  const porSetor = agruparPor(dominios, (d) => d._setor);
  const ordemSetores = Object.keys(SETORES).filter((s) => porSetor.has(s));
  for (const s of porSetor.keys()) if (!ordemSetores.includes(s)) ordemSetores.push(s);

  const grupos = contar(ok, (d) => d._grupo, { incluirNulos: true, rotuloNulo: 'Não registrado' }).map((g) => ({
    ...g,
    cor: g.rotulo === 'Não registrado' ? 'var(--indeterminado)' : ehGrupoPQ(g.rotulo) ? 'var(--pq)' : 'var(--classico)',
    dica: g.rotulo === 'Não registrado' ? null : ehGrupoPQ(g.rotulo) ? 'Grupo híbrido/pós-quântico (ML-KEM)' : 'Grupo clássico (vulnerável a computador quântico)',
  }));

  const suportam = ok.filter((d) => d._suporta === true);
  const aceitos = contar(suportam, (d) => (d.tls?.pq?.grupos_pq_aceitos ?? []).map(normalizarGrupo)).map((g) => ({ ...g, cor: 'var(--pq)' }));

  // Matriz suporta × negociado
  const linhas = [
    { chave: true, rotulo: 'Suporta PQ' },
    { chave: false, rotulo: 'Não suporta' },
    { chave: null, rotulo: 'Indeterminado' },
  ];
  const cel = (sup, neg) => ok.filter((d) => d._suporta === sup && (neg === null ? d._negociaPQ == null : d._negociaPQ === neg)).length;
  const prefereClassico = ok.filter((d) => d._suporta === true && d._negociaPQ === false);

  return (
    <section className="secao" id="pq" aria-labelledby="titulo-pq">
      <h2 id="titulo-pq">Proteção pós-quântica</h2>
      <p className="intro">
        A pergunta central: os servidores já trocam chaves com <strong>ML-KEM</strong> (híbrido com X25519 ou curvas NIST),
        protegendo o tráfego de hoje contra a decifração futura por computadores quânticos (<em>harvest now, decrypt later</em>)?
      </p>

      <aside className="nota" role="note">
        <strong>“Suporta” ≠ “negociado”.</strong> <em>Suporta</em> significa que o servidor completou um handshake em que o cliente
        ofereceu <em>somente</em> grupos PQ/híbridos. <em>Negociado</em> é o grupo escolhido quando o cliente oferece PQ primeiro e
        clássicos depois — o que o artigo de referência mediu e o que um navegador moderno obtém na prática. Um servidor pode suportar
        PQ e ainda assim preferir um grupo clássico.
      </aside>

      <div className="grade">
        <Cartao titulo="Suporte PQ por setor" subtitulo="Todos os domínios mapeados; o percentual à direita é sobre os que têm HTTPS válido." largo>
          <Legenda itens={LEGENDA_PQ} />
          <div className="pilha-setores">
            {ordemSetores.map((s) => {
              const lista = porSetor.get(s);
              const dist = distribuicaoPQ(lista);
              const comTls = lista.length - dist.sem_tls;
              return (
                <BarraEmpilhada
                  key={s}
                  rotulo={`${SETORES[s] ?? s} (${lista.length})`}
                  segmentos={segmentosPQ(dist)}
                  direita={
                    <>
                      <strong>{fmtPct(dist.pq, comTls)}</strong> PQ
                    </>
                  }
                />
              );
            })}
            <BarraEmpilhada
              rotulo={`Total (${dominios.length})`}
              segmentos={segmentosPQ(distribuicaoPQ(dominios))}
              direita={
                <>
                  <strong>{fmtPct(distribuicaoPQ(dominios).pq, ok.length)}</strong> PQ
                </>
              }
            />
          </div>
        </Cartao>

        <Cartao titulo="Grupo de troca de chaves negociado" subtitulo="Cliente oferece PQ primeiro e clássicos depois (como no artigo). Base: domínios com HTTPS válido.">
          <Legenda itens={[{ rotulo: 'Híbrido/PQ', cor: 'var(--pq)' }, { rotulo: 'Clássico', cor: 'var(--classico)' }]} />
          <ListaBarras itens={grupos} total={ok.length} rotuloLargo />
        </Cartao>

        <Cartao titulo="Suporta × negocia" subtitulo="Cruzamento entre o teste forçado (só PQ) e a negociação normal.">
          <table className="matriz">
            <thead>
              <tr>
                <th scope="col"><span className="sr">Teste forçado</span></th>
                <th scope="col">Negocia PQ</th>
                <th scope="col">Negocia clássico</th>
                <th scope="col">Sem registro</th>
              </tr>
            </thead>
            <tbody>
              {linhas.map((l) => (
                <tr key={String(l.chave)}>
                  <th scope="row">{l.rotulo}</th>
                  {[true, false, null].map((neg) => {
                    const v = cel(l.chave, neg);
                    const tipo = l.chave === true && neg === true ? 'm-pq' : l.chave === true && neg === false ? 'm-alerta' : '';
                    return (
                      <td key={String(neg)} className={v ? tipo : 'm-zero'}>
                        {v}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
          {prefereClassico.length > 0 ? (
            <p className="obs">
              <strong>{prefereClassico.length}</strong> domínio(s) suportam PQ mas preferem um grupo clássico na negociação normal:{' '}
              {prefereClassico.map((d) => d.dominio).join(', ')}.
            </p>
          ) : (
            <p className="obs">Nenhum servidor que suporta PQ prefere grupo clássico.</p>
          )}
        </Cartao>

        <Cartao titulo="Grupos PQ aceitos" subtitulo={`Entre os ${suportam.length} domínios que suportam PQ (um domínio pode aceitar vários).`}>
          <ListaBarras itens={aceitos} total={suportam.length} vazio="Nenhum domínio com suporte PQ." />
        </Cartao>
      </div>
    </section>
  );
}

// ---------------- Criptografia e hash ----------------

function dist(lista, dimensao, fn, extra = {}) {
  return contar(lista, fn, extra).map((i) => ({ ...i, fraco: ehFraco(dimensao, i.rotulo) }));
}

export function SecaoCripto({ dominios }) {
  const ok = dominios.filter((d) => d._okTls);
  const comCert = ok.filter((d) => d.tls?.certificado);
  const legados = ok.filter((d) => d._legado);

  const versoesAceitas = contar(ok, (d) => d._versoes)
    .map((i) => ({ ...i, fraco: ehVersaoLegada(i.rotulo) }))
    .sort((a, b) => String(a.rotulo).localeCompare(String(b.rotulo)));

  const validade = ORDEM_VALIDADE.map((f) => ({
    rotulo: f,
    valor: comCert.filter((d) => faixaValidade(d._dias) === f).length,
    fraco: f === 'Expirado',
    cor: f === 'Até 30 dias' ? 'var(--aviso)' : undefined,
  })).filter((i) => i.valor > 0);

  const verificacao = contar(comCert, (d) => (d.tls.certificado.verificacao === 'ok' ? 'Válido (ok)' : d.tls.certificado.verificacao)).map(
    (i) => ({ ...i, fraco: i.rotulo !== 'Válido (ok)', cor: i.rotulo === 'Válido (ok)' ? 'var(--bom)' : undefined }),
  );

  const sitesOk = dominios.filter((d) => d.site?.ok && (d._okTls || d._status === 'sem_https'));
  const redireciona = sitesOk.filter((d) => d.site?.http_redireciona_https === true).length;
  const hsts = sitesOk.filter((d) => d.site?.hsts).length;

  return (
    <section className="secao" id="cripto" aria-labelledby="titulo-cripto">
      <h2 id="titulo-cripto">Criptografia e hash</h2>
      <p className="intro">
        Parâmetros do handshake e do certificado nos {ok.length} domínios com HTTPS válido. Itens marcados com{' '}
        <span className="marcador-fraco">⚠ em vermelho</span> são obsoletos ou fracos.
      </p>

      {legados.length > 0 && (
        <aside className="nota nota-critica" role="note">
          <strong>⚠ {legados.length} domínio(s) ainda aceitam TLS 1.0/1.1</strong> (versões descontinuadas pela RFC 8996):{' '}
          {legados.map((d) => d.dominio).join(', ')}.
        </aside>
      )}

      <div className="grade">
        <Cartao titulo="Versão TLS negociada">
          <ListaBarras itens={dist(ok, 'versao', (d) => d.tls?.versao)} total={ok.length} />
        </Cartao>
        <Cartao titulo="Versões aceitas" subtitulo="Um domínio pode aceitar várias versões.">
          <ListaBarras itens={versoesAceitas} total={ok.length} />
        </Cartao>
        <Cartao titulo="Suíte de cifra negociada">
          <ListaBarras itens={dist(ok, 'cifra', (d) => d.tls?.cifra)} total={ok.length} rotuloLargo />
        </Cartao>
        <Cartao titulo="Cifra simétrica">
          <ListaBarras itens={dist(ok, 'cifra_simetrica', (d) => d.tls?.cifra_simetrica)} total={ok.length} />
        </Cartao>
        <Cartao titulo="Hash da suíte">
          <ListaBarras itens={dist(ok, 'hash', (d) => d.tls?.hash)} total={ok.length} />
        </Cartao>
        <Cartao titulo="Suíte preferida em TLS 1.2" subtitulo="Quando o servidor ainda aceita TLS 1.2.">
          <ListaBarras itens={dist(ok, 'cifra_tls12', (d) => d.tls?.cifra_tls12)} total={ok.length} rotuloLargo vazio="Nenhum domínio aceita TLS 1.2." />
        </Cartao>
        <Cartao titulo="Chave do certificado">
          <ListaBarras itens={dist(comCert, 'chave', (d) => d.tls.certificado.chave)} total={comCert.length} />
        </Cartao>
        <Cartao titulo="Assinatura do certificado">
          <ListaBarras itens={dist(comCert, 'assinatura', (d) => d.tls.certificado.assinatura)} total={comCert.length} rotuloLargo />
        </Cartao>
        <Cartao titulo="Esquema de assinatura do handshake">
          <ListaBarras itens={dist(ok, 'assinatura_handshake', (d) => d.tls?.assinatura_handshake)} total={ok.length} rotuloLargo />
        </Cartao>
        <Cartao titulo="Emissor do certificado">
          <ListaBarras itens={contar(comCert, (d) => d.tls.certificado.emissor)} total={comCert.length} rotuloLargo max={8} />
        </Cartao>
        <Cartao titulo="Verificação do certificado">
          <ListaBarras itens={verificacao} total={comCert.length} rotuloLargo />
        </Cartao>
        <Cartao titulo="Validade restante do certificado">
          <ListaBarras itens={validade} total={comCert.length} />
        </Cartao>
        <Cartao titulo="Configuração HTTP" subtitulo={`Entre os ${sitesOk.length} sites que responderam.`}>
          <ListaBarras
            itens={[
              { rotulo: 'Redireciona HTTP → HTTPS', valor: redireciona, cor: 'var(--bom)' },
              { rotulo: 'Envia HSTS', valor: hsts, cor: 'var(--bom)' },
            ]}
            total={sitesOk.length}
            rotuloLargo
          />
        </Cartao>
      </div>
    </section>
  );
}

// ---------------- Hospedagem / ASN ----------------

export function SecaoHospedagem({ dominios }) {
  const comDns = dominios.filter((d) => d.dns?.ok);
  const porOrg = agruparPor(comDns, (d) => (d._org ? `${d._org}${d._asn ? ` (${d._asn})` : ''}` : 'Não identificado'));
  const provedores = [...porOrg.entries()]
    .map(([rotulo, lista]) => ({ rotulo, lista, dist: distribuicaoPQ(lista) }))
    .sort((a, b) => b.lista.length - a.lista.length || a.rotulo.localeCompare(b.rotulo, 'pt-BR'));
  const LIMITE = 10;
  let visiveis = provedores;
  if (provedores.length > LIMITE) {
    const resto = provedores.slice(LIMITE - 1);
    const lista = resto.flatMap((p) => p.lista);
    visiveis = [...provedores.slice(0, LIMITE - 1), { rotulo: `Outros (${resto.length} provedores)`, lista, dist: distribuicaoPQ(lista) }];
  }
  const maxN = Math.max(...visiveis.map((p) => p.lista.length), 1);

  const totalPQ = dominios.filter((d) => d._classePQ === 'pq').length;
  const topPQ = provedores
    .map((p) => ({ rotulo: p.rotulo, pq: p.dist.pq }))
    .sort((a, b) => b.pq - a.pq)[0];
  const paises = contar(comDns, (d) => d.hospedagem?.pais, { incluirNulos: true, rotuloNulo: 'Não identificado' });

  return (
    <section className="secao" id="hospedagem" aria-labelledby="titulo-hosp">
      <h2 id="titulo-hosp">Hospedagem e concentração por ASN</h2>
      <p className="intro">
        O suporte PQ costuma vir “de graça” do provedor (CDN ou pilha de software atualizada), não de uma decisão do órgão ou da empresa.
        Correlacionar com o ASN é o trabalho futuro sugerido pelo artigo.
        {totalPQ > 0 && topPQ && (
          <>
            {' '}Neste levantamento, <strong>{topPQ.pq} de {totalPQ}</strong> domínios com suporte PQ ({fmtPct(topPQ.pq, totalPQ)}) estão em{' '}
            <strong>{topPQ.rotulo}</strong>.
          </>
        )}
      </p>
      <div className="grade">
        <Cartao titulo="Principais provedores" subtitulo="Comprimento da barra = nº de domínios; cores = situação PQ." largo>
          <Legenda itens={LEGENDA_PQ} />
          <div className="provedores">
            {visiveis.map((p) => (
              <div className="provedor" key={p.rotulo}>
                <span className="prov-rotulo" title={p.rotulo}>{p.rotulo}</span>
                <span className="prov-trilho">
                  <span style={{ width: `${(100 * p.lista.length) / maxN}%`, display: 'block' }}>
                    <BarraEmpilhada segmentos={segmentosPQ(p.dist)} alturaFina rotulo={null} />
                  </span>
                </span>
                <span className="valor">
                  {p.lista.length} <span className="pct">{fmtPct(p.dist.pq, p.lista.length - p.dist.sem_tls)} PQ</span>
                </span>
              </div>
            ))}
          </div>
        </Cartao>
        <Cartao titulo="País do endereço IP" subtitulo="Conforme a base de ASN; CDNs aparecem no país da sede.">
          <ListaBarras itens={paises} total={comDns.length} />
        </Cartao>
      </div>
    </section>
  );
}


import {
  SETORES, contar, distribuicaoPQ, agruparPor, fmtPct, fmtN, ehGrupoPQ, ehFraco, ORDEM_VALIDADE, normalizarGrupo,
  CLASSES_EMAIL, ORDEM_EMAIL, classeMx, ehBloqueioPorta25,
} from './dados.js';
import { FACETAS, ORDEM_EXPIRACAO, ORDEM_IDADE, faixaExpiracao } from './filtros.js';

// Agregação por setor com supressão: grupos com menos de MIN_CELULA domínios são unidos em "Outros";
// se ainda forem pequenos, os valores são suprimidos — uma contagem sobre 1 ou 2 domínios os identificaria.
const MIN_CELULA = 5;
function agregarPorSetor(lista) {
  const grupos = [...agruparPor(lista, (d) => d._setor).entries()];
  const grandes = grupos.filter(([, l]) => l.length >= MIN_CELULA);
  const pequenos = grupos.filter(([, l]) => l.length < MIN_CELULA).flatMap(([, l]) => l);
  return [...grandes, ...(pequenos.length ? [['__outros', pequenos]] : [])]
    .sort((a, b) => (a[0] === '__outros') - (b[0] === '__outros') || b[1].length - a[1].length)
    .map(([setor, l]) => ({ setor, lista: l, n: l.length, suprimido: l.length < MIN_CELULA }));
}
const nomeSetor = (s) => (s === '__outros' ? 'Outros setores' : SETORES[s] ?? s);
import { ListaBarras, BarraEmpilhada, Figura, segmentosPQ } from './graficos.jsx';
import { useContagem } from './movimento.js';

export const Nota = ({ n }) => (
  <sup className="ref-nota">
    <a href={`#nota-${n}`} aria-label={`nota ${n}`}>
      {n}
    </a>
  </sup>
);

export function Secao({ num, id, titulo, intro, children }) {
  return (
    <section className="secao" id={id} aria-labelledby={`t-${id}`}>
      <header className="secao-cab">
        <span className="secao-num">{String(num).padStart(2, '0')}</span>
        <h2 id={`t-${id}`}>{titulo}</h2>
      </header>
      {intro && <div className="secao-intro">{intro}</div>}
      {children}
    </section>
  );
}

// Distribuição de uma faceta, já marcando itens fracos.
function dist(lista, faceta) {
  return contar(lista, FACETAS[faceta].fn).map((i) => ({ ...i, fraco: ehFraco(faceta, i.rotulo) }));
}

// ---------------- números principais ----------------

function Numero({ valor, formato = 'n', total }) {
  const v = useContagem(valor);
  if (formato === 'pct') return <span>{total > 0 ? Math.round((100 * v) / total) : '—'}{total > 0 && <span className="unid">%</span>}</span>;
  return <span>{fmtN(Math.round(v))}</span>;
}

export function Indicadores({ dominios, todos = dominios, incluir = false }) {
  const nConf = todos.filter((d) => d._validacao === 'confirmado').length;
  const nProv = todos.filter((d) => d._validacao === 'provavel').length;
  const nNao = todos.filter((d) => d._validacao === 'nao_confirmado' || d._validacao === 'sem_validacao').length;
  const total = dominios.length;
  const ok = dominios.filter((d) => d._okTls);
  const pq = ok.filter((d) => d._suporta === true).length;
  const negociaPQ = ok.filter((d) => d._negociaPQ === true).length;
  const tls13 = ok.filter((d) => d.tls?.versao === 'TLSv1.3').length;
  const pub = dominios.filter((d) => d._setor === 'publico');
  const priv = dominios.filter((d) => d._setor === 'privado');
  const pqDe = (lista) => {
    const okL = lista.filter((d) => d._okTls);
    return [okL.filter((d) => d._suporta === true).length, okL.length];
  };
  const [pqPub, okPub] = pqDe(pub);
  const [pqPriv, okPriv] = pqDe(priv);

  return (
    <section className="numeros" aria-label="Números principais">
      <div className="numero">
        <span className="num-valor"><Numero valor={total} /></span>
        <span className="num-rotulo">domínios na base<Nota n={7} /></span>
        <span className="num-nota">
          {fmtN(nConf)} confirmados · {fmtN(nProv)} prováveis · {fmtN(nNao)} não confirmados{incluir ? '' : ' (fora)'}
        </span>
      </div>
      <div className="numero">
        <span className="num-valor"><Numero valor={ok.length} /></span>
        <span className="num-rotulo">com HTTPS válido</span>
        <span className="num-nota">{fmtPct(ok.length, total)} dos mapeados</span>
      </div>
      <div className="numero destaque">
        <span className="num-valor"><Numero valor={pq} formato="pct" total={ok.length} /></span>
        <span className="num-rotulo">suportam troca de chaves PQ<Nota n={1} /></span>
        <span className="num-nota">{fmtN(pq)} de {fmtN(ok.length)} com HTTPS válido</span>
      </div>
      <div className="numero">
        <span className="num-valor"><Numero valor={negociaPQ} formato="pct" total={ok.length} /></span>
        <span className="num-rotulo">negociam PQ na prática</span>
        <span className="num-nota">{fmtN(negociaPQ)} escolhem ML-KEM quando o cliente oferece os dois</span>
      </div>
      <div className="numero">
        <span className="num-valor"><Numero valor={tls13} formato="pct" total={ok.length} /></span>
        <span className="num-rotulo">usam TLS 1.3</span>
        <span className="num-nota">{fmtN(tls13)} de {fmtN(ok.length)}</span>
      </div>
      <div className="numero">
        <span className="num-valor num-par">
          <Numero valor={pqPub} formato="pct" total={okPub} />
          <span className="num-sep">/</span>
          <Numero valor={pqPriv} formato="pct" total={okPriv} />
        </span>
        <span className="num-rotulo">PQ: públicos / privados</span>
        <span className="num-nota">{fmtN(pqPub)} de {fmtN(okPub)} públicos; {fmtN(pqPriv)} de {fmtN(okPriv)} privados (base: {fmtN(pub.length)} públicos, {fmtN(priv.length)} privados)</span>
      </div>
    </section>
  );
}

// ---------------- 01 Proteção pós-quântica ----------------

export function SecaoPQ({ dominios, filtros, aoFiltrar, definirFiltros }) {
  const ok = dominios.filter((d) => d._okTls);
  const porSetor = agruparPor(dominios, (d) => d._setor);
  const ordemSetores = Object.keys(SETORES).filter((s) => porSetor.has(s));
  for (const s of porSetor.keys()) if (!ordemSetores.includes(s)) ordemSetores.push(s);

  const grupos = dist(ok, 'grupo').map((g) => ({
    ...g,
    cor: ehGrupoPQ(g.rotulo) ? 'var(--pq)' : 'var(--classico)',
    sub: ehGrupoPQ(g.rotulo) ? 'híbrido PQ' : 'clássico',
  }));
  const suportam = ok.filter((d) => d._suporta === true);
  const aceitos = contar(suportam, (d) => (d.tls?.pq?.grupos_pq_aceitos ?? []).map(normalizarGrupo)).map((g) => ({ ...g, cor: 'var(--pq)' }));

  const linhas = [
    { chave: true, classe: 'pq', rotulo: 'Suporta PQ' },
    { chave: false, classe: 'classico', rotulo: 'Não suporta' },
    { chave: null, classe: 'indeterminado', rotulo: 'Indeterminado' },
  ];
  const cel = (sup, neg) => ok.filter((d) => d._suporta === sup && (neg === null ? d._negociaPQ == null : d._negociaPQ === neg)).length;
  const prefereClassico = ok.filter((d) => d._suporta === true && d._negociaPQ === false);
  const distTotal = distribuicaoPQ(dominios);

  const clicarSeg = (setor) => (s) => definirFiltros(setor ? { setor, classe: s.chave } : { classe: s.chave });

  return (
    <Secao
      num={1}
      id="pq"
      titulo="Proteção pós-quântica"
      intro={
        <p>
          Os servidores já trocam chaves com <strong>ML-KEM</strong>, sozinho ou em par híbrido com X25519 ou curvas NIST? Sem isso, o
          tráfego gravado hoje pode ser decifrado quando existir um computador quântico capaz (<em>harvest now, decrypt later</em>).
          Dois testes, que não medem a mesma coisa<Nota n={1} />: <em>suporta</em> força um handshake só com grupos PQ;{' '}
          <em>negocia</em> oferece PQ primeiro e clássicos depois, como faz um navegador atual e como mediu o artigo de referência.
        </p>
      }
    >
      <div className="grade">
        <Figura largo
          titulo="Situação PQ por setor"
          nota={
            <>
              Barras: todos os domínios mapeados de cada setor. À direita, a parcela que suporta PQ entre os que têm HTTPS válido<Nota n={2} />.
              Clique num segmento para filtrar a tabela e o mapa.
            </>
          }
        >
          <div className="pilha-setores">
            {ordemSetores.map((s) => {
              const lista = porSetor.get(s);
              const d = distribuicaoPQ(lista);
              const ativo = filtros.setor === s;
              return (
                <BarraEmpilhada
                  key={s}
                  contexto={SETORES[s] ?? s}
                  rotulo={
                    <button type="button" className={`botao-rotulo ${ativo ? 'ativo' : ''}`} aria-pressed={ativo} onClick={() => aoFiltrar('setor', s)}>
                      {SETORES[s] ?? s} <span className="n">({lista.length})</span>
                    </button>
                  }
                  segmentos={segmentosPQ(d)}
                  aoClicar={clicarSeg(s)}
                  selecionado={ativo || !filtros.setor ? filtros.classe : undefined}
                  direita={<><strong>{fmtPct(d.pq, lista.length - d.sem_tls)}</strong> PQ</>}
                />
              );
            })}
            <BarraEmpilhada
              contexto="Total"
              rotulo={<span className="rotulo-total">Total <span className="n">({dominios.length})</span></span>}
              segmentos={segmentosPQ(distTotal)}
              aoClicar={clicarSeg(null)}
              selecionado={!filtros.setor ? filtros.classe : undefined}
              direita={<><strong>{fmtPct(distTotal.pq, ok.length)}</strong> PQ</>}
              rotulosDiretos
            />
          </div>
        </Figura>

        <Figura titulo="Grupo de troca de chaves negociado" nota="Cliente oferece PQ primeiro e clássicos depois. Base: domínios com HTTPS válido.">
          <ListaBarras itens={grupos} total={ok.length} faceta="grupo" filtros={filtros} aoFiltrar={aoFiltrar} empilhar />
        </Figura>

        <Figura titulo="Suporta × negocia"
          nota={
            prefereClassico.length > 0 ? (
              <>
                {prefereClassico.length} domínio(s) aceitam PQ mas escolhem um grupo clássico na negociação normal:{' '}
                {prefereClassico.map((d) => (
                  <code key={d.dominio}>{d.dominio}</code>
                ))}
                .
              </>
            ) : (
              'Nenhum servidor que suporta PQ prefere grupo clássico.'
            )
          }
        >
          <table className="matriz">
            <thead>
              <tr>
                <th scope="col"><span className="sr">Teste forçado</span></th>
                <th scope="col">negocia PQ</th>
                <th scope="col">negocia clássico</th>
                <th scope="col">sem registro</th>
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
        </Figura>

        <FiguraEmail dominios={dominios} filtros={filtros} aoFiltrar={aoFiltrar} />

        <Figura titulo="Grupos PQ aceitos no teste forçado" nota={`Entre os ${suportam.length} domínios que suportam PQ; um domínio pode aceitar vários grupos.`}>
          <ListaBarras itens={aceitos} total={suportam.length} faceta="aceitoPQ" filtros={filtros} aoFiltrar={aoFiltrar} vazio="Nenhum domínio com suporte PQ." empilhar />
        </Figura>
      </div>
    </Secao>
  );
}

// ---------------- 02 Criptografia e hash ----------------

export function SecaoCripto({ dominios, filtros, aoFiltrar }) {
  const ok = dominios.filter((d) => d._okTls);
  const comCert = ok.filter((d) => d.tls?.certificado);
  const legados = ok.filter((d) => d._legado);
  const p = { filtros, aoFiltrar };

  const aceitas = dist(ok, 'aceita').sort((a, b) => String(a.rotulo).localeCompare(String(b.rotulo)));
  const validade = ORDEM_VALIDADE.map((f) => ({
    rotulo: f,
    valor: comCert.filter((d) => FACETAS.validade.fn(d) === f).length,
    fraco: f === 'Expirado',
    cor: f === 'Até 30 dias' ? 'var(--classico)' : undefined,
  })).filter((i) => i.valor > 0);
  const verificacao = dist(comCert, 'verificacao').map((i) => (i.rotulo === 'Válido' ? { ...i, cor: 'var(--tinta-2)' } : i));

  return (
    <Secao
      num={2}
      id="cripto"
      titulo="Criptografia e hash"
      intro={
        <p>
          Parâmetros do handshake e do certificado nos {ok.length} domínios com HTTPS válido. Itens marcados com{' '}
          <span className="marca-fraco-texto">!</span> em vermelho são obsoletos ou fracos.
          {legados.length > 0 && (
            <>
              {' '}
              <strong className="txt-critico">{legados.length} domínio(s) ainda aceitam TLS 1.0/1.1</strong>, versões descontinuadas pela
              RFC 8996.
            </>
          )}
        </p>
      }
    >
      <div className="grade grade-3">
        <Figura titulo="Versão TLS negociada">
          <ListaBarras itens={dist(ok, 'versao')} total={ok.length} faceta="versao" {...p} />
        </Figura>
        <Figura titulo="Versões aceitas" nota="Um domínio pode aceitar várias versões.">
          <ListaBarras itens={aceitas} total={ok.length} faceta="aceita" {...p} />
        </Figura>
        <Figura titulo="Cifra simétrica">
          <ListaBarras itens={dist(ok, 'simetrica')} total={ok.length} faceta="simetrica" {...p} />
        </Figura>
        <Figura titulo="Suíte negociada">
          <ListaBarras itens={dist(ok, 'cifra')} total={ok.length} faceta="cifra" {...p} empilhar />
        </Figura>
        <Figura titulo="Hash da suíte">
          <ListaBarras itens={dist(ok, 'hash')} total={ok.length} faceta="hash" {...p} />
        </Figura>
        <Figura titulo="Suíte preferida em TLS 1.2" nota="Quando o servidor ainda aceita TLS 1.2.">
          <ListaBarras itens={dist(ok, 'cifra12')} total={ok.length} faceta="cifra12" {...p} empilhar vazio="Nenhum domínio aceita TLS 1.2." />
        </Figura>
        <Figura titulo="Chave do certificado">
          <ListaBarras itens={dist(comCert, 'chave')} total={comCert.length} faceta="chave" {...p} />
        </Figura>
        <Figura titulo="Assinatura do certificado">
          <ListaBarras itens={dist(comCert, 'assinatura')} total={comCert.length} faceta="assinatura" {...p} empilhar />
        </Figura>
        <Figura titulo="Assinatura do handshake">
          <ListaBarras itens={dist(ok, 'sighs')} total={ok.length} faceta="sighs" {...p} empilhar />
        </Figura>
        <Figura titulo="Emissor do certificado">
          <ListaBarras itens={dist(comCert, 'emissor')} total={comCert.length} faceta="emissor" {...p} empilhar max={8} />
        </Figura>
        <Figura titulo="Verificação da cadeia">
          <ListaBarras itens={verificacao} total={comCert.length} faceta="verificacao" {...p} empilhar />
        </Figura>
        <Figura titulo="Validade restante">
          <ListaBarras itens={validade} total={comCert.length} faceta="validade" {...p} />
        </Figura>
      </div>
    </Secao>
  );
}

// ---------------- 03 Higiene passiva ----------------

export function SecaoHigiene({ dominios, filtros, aoFiltrar }) {
  const comDns = dominios.filter((d) => d.passivo?.dns);
  const comMx = comDns.filter((d) => (d.passivo.dns.mx ?? []).length > 0);
  const comHttp = dominios.filter((d) => d.passivo?.http);
  const p = { filtros, aoFiltrar };

  if (!comDns.length && !comHttp.length) {
    return (
      <Secao num={3} id="higiene" titulo="Higiene passiva" intro={<p>O arquivo de resultados não traz a coleta passiva (campo <code>passivo</code>).</p>} />
    );
  }

  const ordemDmarc = ['reject', 'quarantine', 'none', 'sem política', 'Sem DMARC'];
  const dmarc = dist(comMx, 'dmarc')
    .map((i) => ({ ...i, cor: i.fraco ? undefined : 'var(--tinta-2)' }))
    .sort((a, b) => ordemDmarc.indexOf(a.rotulo) - ordemDmarc.indexOf(b.rotulo));

  const cabecalhos = [
    ['HSTS', (h) => h.hsts],
    ['Content-Security-Policy', (h) => h.csp],
    ['X-Frame-Options', (h) => h.x_frame_options],
    ['X-Content-Type-Options', (h) => h.x_content_type_options],
    ['Referrer-Policy', (h) => h.referrer_policy],
    ['HTTP/2 (ALPN h2)', (h) => h.alpn === 'h2'],
  ].map(([rotulo, fn]) => ({ rotulo, valor: comHttp.filter((d) => fn(d.passivo.http)).length }));
  const ipv6 = comDns.filter((d) => d.passivo.dns.ipv6 === true).length;
  const caa = comDns.filter((d) => (d.passivo.dns.caa ?? []).length > 0).length;
  const antigos = comHttp.filter((d) => ehFraco('powered', d.passivo.http.x_powered_by) || ehFraco('server', d.passivo.http.server));

  return (
    <Secao
      num={3}
      id="higiene"
      titulo="Higiene passiva"
      intro={
        <p>
          O que se vê sem atacar nada: registros DNS públicos (MX, SPF, DMARC, CAA, NS, AAAA) e os cabeçalhos de uma requisição HTTP
          comum<Nota n={5} />. Não mede criptografia pós-quântica, mas mostra o cuidado geral com a configuração — e onde o e-mail e o
          DNS de cada organização estão concentrados.
          {antigos.length > 0 && (
            <>
              {' '}
              <strong className="txt-critico">{antigos.length} site(s) expõem software sem suporte</strong> no cabeçalho{' '}
              <code>Server</code> ou <code>X-Powered-By</code>.
            </>
          )}
        </p>
      }
    >
      <div className="grade grade-3">
        <Figura titulo="Política DMARC" nota={`Domínios com MX (${comMx.length}). "none" só monitora; não protege contra falsificação.`}>
          <ListaBarras itens={dmarc} total={comMx.length} faceta="dmarc" {...p} />
        </Figura>
        <Figura titulo="SPF: qualificador do “all”" nota={`Domínios com MX (${comMx.length}). "-all" rejeita remetentes não listados; "~all" e "?all" são fracos; "+all" autoriza qualquer servidor (crítico).`}>
          <ListaBarras
            itens={dist(comMx, 'spf').map((i) => ({ ...i, cor: i.fraco ? undefined : 'var(--tinta-2)', sub: i.rotulo === '+all' ? 'crítico' : i.rotulo === '~all' || i.rotulo === '?all' ? 'fraco' : undefined }))}
            total={comMx.length}
            faceta="spf"
            {...p}
          />
        </Figura>
        <Figura titulo="Autenticação e transporte de e-mail" nota={`DNSSEC sobre domínios com DNS (${comDns.length}); demais sobre domínios com MX (${comMx.length}).`}>
          <ListaBarras
            itens={[
              { rotulo: 'DNSSEC (domínios com DNS)', valor: comDns.filter((d) => d.passivo.dns.dnssec === true).length, total: comDns.length },
              { rotulo: 'DKIM encontrado', valor: comMx.filter((d) => (d.passivo.dns.dkim_seletores ?? []).length > 0).length },
              { rotulo: 'MTA-STS', valor: comMx.filter((d) => d.passivo.dns.mta_sts).length },
              { rotulo: 'TLS-RPT', valor: comMx.filter((d) => d.passivo.dns.tls_rpt).length },
            ].map((i) => ({ ...i, cor: 'var(--tinta-2)' }))}
            total={comMx.length}
            empilhar
            proporcional
          />
        </Figura>
        <Figura titulo="Cabeçalhos de segurança e protocolo" nota={`Sites que responderam (${comHttp.length}). Cobertura de cada item.`}>
          <ListaBarras itens={cabecalhos} total={comHttp.length} empilhar proporcional />
        </Figura>
        <Figura titulo="Provedor de e-mail (MX)" nota="Concentração: quem recebe o e-mail das organizações.">
          <ListaBarras itens={dist(comDns, 'email')} total={comDns.length} faceta="email" {...p} />
        </Figura>
        <Figura titulo="Provedor de DNS (NS)">
          <ListaBarras itens={dist(comDns, 'dnsprov')} total={comDns.length} faceta="dnsprov" {...p} empilhar />
        </Figura>
        <Figura titulo="IPv6 e CAA" nota={`Domínios com DNS (${comDns.length}).`}>
          <ListaBarras
            itens={[
              { rotulo: 'Publica AAAA (IPv6)', valor: ipv6 },
              { rotulo: 'Publica CAA', valor: caa },
            ]}
            total={comDns.length}
            empilhar
            proporcional
          />
        </Figura>
        <Figura titulo="Servidor exposto (Server)">
          <ListaBarras itens={dist(comHttp, 'server')} total={comHttp.length} faceta="server" {...p} />
        </Figura>
        <Figura titulo="Linguagem exposta (X-Powered-By)" nota="PHP anterior a 8.1 está sem correções de segurança.">
          <ListaBarras itens={dist(comHttp, 'powered')} total={comHttp.length} faceta="powered" {...p} />
        </Figura>
      </div>
    </Secao>
  );
}

// ---------------- 04 Hospedagem ----------------

export function SecaoHospedagem({ dominios, filtros, aoFiltrar, definirFiltros }) {
  const comDns = dominios.filter((d) => d.dns?.ok);
  const porOrg = agruparPor(comDns, (d) => FACETAS.org.fn(d));
  const provedores = [...porOrg.entries()]
    .map(([rotulo, lista]) => ({ rotulo, lista, dist: distribuicaoPQ(lista), asn: lista[0]?._asn }))
    .sort((a, b) => b.lista.length - a.lista.length || a.rotulo.localeCompare(b.rotulo, 'pt-BR'));
  const LIMITE = 10;
  const visiveis = provedores.slice(0, LIMITE);
  const restantes = provedores.length - visiveis.length;
  const maxN = Math.max(...visiveis.map((p) => p.lista.length), 1);
  const totalPQ = dominios.filter((d) => d._classePQ === 'pq').length;
  const topPQ = [...provedores].sort((a, b) => b.dist.pq - a.dist.pq)[0];

  return (
    <Secao
      num={5}
      id="hospedagem"
      titulo="Hospedagem e concentração por ASN"
      intro={
        <p>
          O suporte PQ costuma vir do provedor — uma CDN ou uma pilha de software atualizada —, não de uma decisão do órgão ou da
          empresa. Correlacionar com o ASN é o trabalho futuro sugerido pelo artigo.
          {totalPQ > 0 && topPQ && (
            <>
              {' '}
              Aqui, <strong>{topPQ.dist.pq} de {totalPQ}</strong> domínios com suporte PQ ({fmtPct(topPQ.dist.pq, totalPQ)}) estão em{' '}
              <strong>{topPQ.rotulo}</strong>.
            </>
          )}
        </p>
      }
    >
      <div className="grade">
        <Figura largo
          titulo="Principais provedores e situação PQ"
          nota={`Comprimento = número de domínios; cores como na Fig. 1. Clique no nome para filtrar pelo provedor, ou num segmento para provedor e situação.${restantes ? ` ${restantes} provedor(es) menores omitidos.` : ''}`}
        >
          <div className="provedores">
            {visiveis.map((p) => {
              const ativo = filtros.org === p.rotulo;
              return (
                <div className={`provedor ${ativo ? 'ativo' : ''}`} key={p.rotulo}>
                  <button type="button" className="botao-rotulo prov-rotulo" aria-pressed={ativo} onClick={() => aoFiltrar('org', p.rotulo)} title={p.rotulo}>
                    {p.rotulo}
                    {p.asn && <span className="mono n"> {p.asn}</span>}
                  </button>
                  <span className="prov-trilho">
                    <span style={{ width: `${(100 * p.lista.length) / maxN}%`, display: 'block' }}>
                      <BarraEmpilhada
                        segmentos={segmentosPQ(p.dist)}
                        fina
                        contexto={p.rotulo}
                        aoClicar={(s) => definirFiltros({ org: p.rotulo, classe: s.chave })}
                        selecionado={ativo ? filtros.classe : undefined}
                      />
                    </span>
                  </span>
                  <span className="valor">
                    {p.lista.length}
                    <span className="pct">{fmtPct(p.dist.pq, p.lista.length - p.dist.sem_tls)} PQ</span>
                  </span>
                </div>
              );
            })}
          </div>
        </Figura>
        <Figura titulo="País do endereço IP" nota="Segundo a base de ASN; CDNs aparecem no país da sede.">
          <ListaBarras itens={dist(comDns, 'pais')} total={comDns.length} faceta="pais" filtros={filtros} aoFiltrar={aoFiltrar} />
        </Figura>
      </div>
    </Secao>
  );
}

// ---------------- 01 (cont.) E-mail: SMTP com STARTTLS ----------------

function FiguraEmail({ dominios, filtros, aoFiltrar }) {
  const comMx = dominios.filter((d) => (d.passivo?.email_tls ?? []).length > 0);
  if (!comMx.length) {
    return (
      <Figura titulo="E-mail (SMTP/STARTTLS)" nota="O arquivo não traz a sondagem dos servidores de e-mail (passivo.email_tls).">
        <p className="vazio">Sem dados de e-mail.</p>
      </Figura>
    );
  }
  const contagem = Object.fromEntries(ORDEM_EMAIL.map((k) => [k, 0]));
  for (const d of comMx) contagem[d._emailClasse] += 1;
  const segmentos = ORDEM_EMAIL.map((k) => ({ chave: k, rotulo: CLASSES_EMAIL[k].rotulo, valor: contagem[k], cor: CLASSES_EMAIL[k].cor, textura: CLASSES_EMAIL[k].textura }));

  // MX distintos (um servidor de provedor costuma atender várias organizações).
  // Para o mesmo host vindo de vários domínios, vale a observação conclusiva (uma falha de rede
  // numa sondagem não apaga o resultado obtido em outra).
  const mx = new Map();
  const sondagens = comMx.flatMap((d) => d.passivo.email_tls.filter((m) => m?.mx));
  for (const m of sondagens) {
    const atual = mx.get(m.mx);
    if (!atual || (classeMx(atual) === 'indeterminado' && classeMx(m) !== 'indeterminado')) mx.set(m.mx, m);
  }
  const mxs = [...mx.values()];
  const porClasse = Object.fromEntries(['pq', 'classico', 'sem_starttls', 'indeterminado'].map((k) => [k, mxs.filter((m) => classeMx(m) === k).length]));
  const bloqueados = sondagens.filter((m) => m.erro && ehBloqueioPorta25(m.erro)).length;
  const grupos = contar(
    mxs.filter((m) => classeMx(m) === 'pq' || classeMx(m) === 'classico'),
    (m) => normalizarGrupo(m.grupo_negociado),
  ).map((g) => ({ ...g, cor: ehGrupoPQ(g.rotulo) ? 'var(--pq)' : 'var(--classico)', sub: ehGrupoPQ(g.rotulo) ? 'híbrido PQ' : 'clássico' }));

  return (
    <Figura
      largo
      titulo="E-mail (SMTP com STARTTLS): os servidores MX também trocam chaves PQ?"
      nota={
        <>
          Barra: domínios com MX ({comMx.length}), pela situação do conjunto de MX. À direita: {mxs.length} servidores MX distintos —{' '}
          {porClasse.pq} com PQ, {porClasse.classico} só clássicos, {porClasse.sem_starttls} sem STARTTLS, {porClasse.indeterminado} indeterminados.
          {bloqueados > 0 && (
            <>
              {' '}
              <strong>{bloqueados} de {sondagens.length} sondagens de MX falharam por erro de rede na porta 25</strong> e contam como indeterminadas (comum em redes residenciais e
              corporativas); isso não diz nada sobre o servidor<Nota n={8} />.
            </>
          )}
        </>
      }
    >
      <div className="email-grade">
        <BarraEmpilhada
          contexto="E-mail"
          rotulo={<span className="rotulo-total">Domínios com MX <span className="n">({comMx.length})</span></span>}
          segmentos={segmentos}
          aoClicar={(s) => aoFiltrar('emailpq', s.chave)}
          selecionado={filtros.emailpq}
          direita={<><strong>{fmtPct(contagem.pq + contagem.parcial, comMx.length - contagem.indeterminado)}</strong> PQ</>}
          rotulosDiretos
        />
        <div>
          <p className="mini-titulo">Grupo negociado nos MX que aceitaram STARTTLS</p>
          <ListaBarras itens={grupos} total={grupos.reduce((s, g) => s + g.valor, 0)} faceta="mxgrupo" filtros={filtros} aoFiltrar={aoFiltrar} empilhar vazio="Nenhum MX respondeu." />
        </div>
      </div>
    </Figura>
  );
}

// ---------------- 04 Manutenção, privacidade e exposição ----------------

export function SecaoManutencao({ dominios, filtros, aoFiltrar }) {
  const p = { filtros, aoFiltrar };
  const com = (bloco) => dominios.filter((d) => d.enriquecimento?.[bloco]);
  const ct = com('ct');
  const pag = com('pagina');
  const rdap = com('rdap');
  const wb = com('wayback');
  const idb = com('internetdb');
  const rep = com('reputacao');

  if (!ct.length && !pag.length && !rdap.length && !wb.length && !idb.length) {
    return (
      <Secao num={4} id="manutencao" titulo="Manutenção, privacidade e exposição" intro={<p>O arquivo de resultados não traz o enriquecimento (campo <code>enriquecimento</code>).</p>} />
    );
  }

  // CT: certificados emitidos por CA (soma) e domínios por CA
  const certsPorCA = new Map();
  for (const d of ct) for (const [ca, n] of Object.entries(d.enriquecimento.ct.emissores ?? {})) certsPorCA.set(ca, (certsPorCA.get(ca) ?? 0) + (Number(n) || 0));
  const totalCerts = [...certsPorCA.values()].reduce((s, n) => s + n, 0);
  const cas = contar(ct, FACETAS.ca.fn).map((i) => ({ ...i, sub: `${fmtN(certsPorCA.get(i.rotulo) ?? 0)} certificados` }));

  // Página
  const comLibs = pag.filter((d) => (d.enriquecimento.pagina.bibliotecas ?? []).length > 0);
  const comVelha = pag.filter((d) => (d.enriquecimento.pagina.bibliotecas ?? []).some((b) => b.desatualizada));
  const cmsVelho = pag.filter((d) => /^WordPress$/i.test(d.enriquecimento.pagina.cms ?? '') && /^[0-5]\./.test(d.enriquecimento.pagina.cms_versao ?? ''));
  const cmsItens = contar(pag, FACETAS.cms.fn).map((i) => (i.rotulo === 'Não identificado' ? { ...i, cor: 'var(--tinta-3)' } : i));
  const libsVelhas = contar(pag, FACETAS.libvelha.fn).map((i) => ({ ...i, fraco: true }));

  // LGPD: rastreadores × política × banner
  const temR = (d) => (d.enriquecimento.pagina.rastreadores ?? []).length > 0;
  const lgpd = [
    { rotulo: 'Com rastreadores', lista: pag.filter(temR) },
    { rotulo: 'Sem rastreadores', lista: pag.filter((d) => !temR(d)) },
  ];
  const polBan = (l, pol, ban) => l.filter((d) => Boolean(d.enriquecimento.pagina.politica_privacidade) === pol && Boolean(d.enriquecimento.pagina.banner_cookies) === ban).length;
  const rastreadoresSemPolitica = pag.filter((d) => temR(d) && !d.enriquecimento.pagina.politica_privacidade).length;

  // Cookies e página
  const comCookies = pag.filter((d) => (d.enriquecimento.pagina.cookies?.total ?? 0) > 0);
  const cookies = [
    { rotulo: 'Algum cookie sem Secure', valor: comCookies.filter((d) => d.enriquecimento.pagina.cookies.sem_secure > 0).length },
    { rotulo: 'Algum cookie sem HttpOnly', valor: comCookies.filter((d) => d.enriquecimento.pagina.cookies.sem_httponly > 0).length },
    { rotulo: 'Algum cookie sem SameSite', valor: comCookies.filter((d) => d.enriquecimento.pagina.cookies.sem_samesite > 0).length },
  ].map((i) => ({ ...i, fraco: i.valor > 0 }));
  const paginaFlags = [
    { rotulo: 'Conteúdo misto (HTTP em página HTTPS)', valor: pag.filter((d) => d.enriquecimento.pagina.conteudo_misto).length, fraco: true },
    { rotulo: 'Publica /.well-known/security.txt', valor: pag.filter((d) => d.enriquecimento.pagina.security_txt).length, cor: 'var(--tinta-2)' },
  ];

  // RDAP
  // Vencimento do registro: SÓ agregado (um domínio prestes a vencer pode ser registrado por terceiros).
  const comExpira = rdap.filter((d) => d.enriquecimento.rdap.dias_para_expirar != null);
  const faixa = (d) => faixaExpiracao(d.enriquecimento.rdap.dias_para_expirar);
  const expiracao = ORDEM_EXPIRACAO.map((f) => ({
    rotulo: f,
    valor: comExpira.filter((d) => faixa(d) === f).length,
    fraco: f === 'Vencido' || f === 'Menos de 30 dias',
    cor: f === '30 a 59 dias' ? 'var(--classico)' : undefined,
  }));
  const linhasExpira = agregarPorSetor(comExpira);
  const titulares = contar(rdap, FACETAS.titular.fn).map((i) => ({ ...i, exibir: FACETAS.titular.fmt(i.rotulo), fraco: i.rotulo === 'pessoa_fisica' }));

  // Wayback
  const idades = ORDEM_IDADE.map((f) => ({ rotulo: f, valor: wb.filter((d) => FACETAS.idade.fn(d) === f).length })).filter((i) => i.valor > 0);
  const semRegistro = dominios.filter((d) => d.enriquecimento && !d.enriquecimento.wayback).length;

  // Exposição: SÓ agregados por setor (nunca por domínio)
  const PORTAS_WEB = new Set([80, 443]);
  // Grupos com menos de MIN_CELULA domínios são unidos em "Outros"; se ainda forem pequenos, os valores
  // são suprimidos — uma contagem sobre 1 ou 2 domínios identificaria o domínio.
  const linhasExp = agregarPorSetor(idb).map(({ setor, lista: l, n, suprimido }) => ({
      suprimido,
      setor,
      n,
      portas: l.filter((d) => (d.enriquecimento.internetdb.portas ?? []).some((x) => !PORTAS_WEB.has(Number(x)))).length,
      cve: l.filter((d) => (d.enriquecimento.internetdb.cves_total ?? 0) > 0).length,
      cves: l.reduce((s, d) => s + (Number(d.enriquecimento.internetdb.cves_total) || 0), 0),
    }));
  const portasAgg = contar(idb, (d) => (d.enriquecimento.internetdb.portas ?? []).filter((x) => !PORTAS_WEB.has(Number(x))).map(String)).map((i) => ({ ...i, rotulo: i.rotulo, exibir: `porta ${i.rotulo}` }));
  const listados = rep.filter((d) => d.enriquecimento.reputacao.listado === true).length;
  const comErros = dominios.filter((d) => (d.enriquecimento?.erros ?? []).length > 0).length;

  return (
    <Secao
      num={4}
      id="manutencao"
      titulo="Manutenção, privacidade e exposição"
      intro={
        <p>
          Sinais de cuidado contínuo, de fontes públicas: histórico de certificados (Certificate Transparency), o que a página inicial
          carrega, registro do domínio (RDAP), arquivo da web (Wayback Machine) e varreduras públicas de portas (InternetDB).
          Portas expostas, vulnerabilidades e vencimento do registro aparecem <strong>só agregados</strong>, nunca por domínio<Nota n={9} />.
          {comErros > 0 && <> {comErros} domínio(s) tiveram alguma fonte indisponível na coleta.</>}
        </p>
      }
    >
      <div className="grade grade-3">
        <Figura titulo="CAs que emitiram certificados (CT)" nota={`${fmtN(ct.length)} domínios com histórico; ${fmtN(totalCerts)} certificados no total. Barra: domínios por CA.`}>
          <ListaBarras itens={cas} total={ct.length} faceta="ca" {...p} empilhar />
        </Figura>
        <Figura titulo="CMS identificado" nota={cmsVelho.length ? `${cmsVelho.length} WordPress em versão 5.x ou anterior.` : `Páginas analisadas: ${pag.length}.`}>
          <ListaBarras itens={cmsItens} total={pag.length} faceta="cms" {...p} />
        </Figura>
        <Figura titulo="Bibliotecas JavaScript desatualizadas" nota={`${comVelha.length} de ${comLibs.length} páginas com bibliotecas identificadas usam ao menos uma versão desatualizada.`}>
          <ListaBarras itens={libsVelhas} total={pag.length} faceta="libvelha" {...p} empilhar vazio="Nenhuma biblioteca desatualizada identificada." />
        </Figura>
        <Figura
          titulo="Rastreadores × política de privacidade e aviso de cookies (LGPD)"
          nota={`${rastreadoresSemPolitica} página(s) carregam rastreadores de terceiros sem link para política de privacidade.`}
        >
          <table className="matriz matriz-lgpd">
            <thead>
              <tr>
                <th scope="col"><span className="sr">Rastreadores</span></th>
                <th scope="col">política e aviso</th>
                <th scope="col">só política</th>
                <th scope="col">só aviso</th>
                <th scope="col">nenhum</th>
              </tr>
            </thead>
            <tbody>
              {lgpd.map((l) => (
                <tr key={l.rotulo}>
                  <th scope="row">{l.rotulo} <span className="n">({l.lista.length})</span></th>
                  {[[true, true], [true, false], [false, true], [false, false]].map(([pol, ban]) => {
                    const v = polBan(l.lista, pol, ban);
                    const ruim = l.rotulo === 'Com rastreadores' && !pol;
                    return (
                      <td key={`${pol}${ban}`} className={!v ? 'm-zero' : ruim ? 'm-critico' : ''}>
                        {v}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </Figura>
        <Figura titulo="Rastreadores de terceiros mais comuns" nota={`Páginas analisadas: ${pag.length}.`}>
          <ListaBarras itens={contar(pag, FACETAS.rastreador.fn)} total={pag.length} faceta="rastreador" {...p} empilhar vazio="Nenhum rastreador identificado." />
        </Figura>
        <Figura titulo="Cookies e página" nota={`Cookies: páginas que definem cookies (${comCookies.length}). Demais: páginas analisadas (${pag.length}).`}>
          <ListaBarras itens={cookies.map((i) => ({ ...i, total: comCookies.length }))} total={comCookies.length} empilhar proporcional />
          <div className="espaco" />
          <ListaBarras itens={paginaFlags} total={pag.length} empilhar proporcional />
        </Figura>
        <Figura
          largo
          titulo="Vencimento do registro do domínio (RDAP), agregado"
          nota={
            <>
              Domínios com data de expiração informada ({comExpira.length}); .gov.br não informa. Só em agregado, como portas e CVEs: um
              domínio vencido ou prestes a vencer pode ser registrado por terceiros, por isso não listamos nomes<Nota n={9} />.
            </>
          }
        >
          <div className="exposicao">
            <table className="tabela-agregada">
              <thead>
                <tr>
                  <th scope="col">Setor</th>
                  <th scope="col" className="num">Com data</th>
                  {ORDEM_EXPIRACAO.map((f) => (
                    <th key={f} scope="col" className="num">{f}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {linhasExpira.map((l) => (
                  <tr key={l.setor}>
                    <th scope="row">{nomeSetor(l.setor)}</th>
                    <td className="num">{l.n}</td>
                    {l.suprimido ? (
                      <td className="num suprimido" colSpan={ORDEM_EXPIRACAO.length}>suprimido (menos de {MIN_CELULA} domínios)</td>
                    ) : (
                      ORDEM_EXPIRACAO.map((f) => {
                        const v = l.lista.filter((d) => faixa(d) === f).length;
                        return (
                          <td key={f} className={`num ${v && (f === 'Vencido' || f === 'Menos de 30 dias') ? 'txt-critico' : ''}`}>
                            {v}
                          </td>
                        );
                      })
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
            <div>
              <p className="mini-titulo">Todas as organizações</p>
              <ListaBarras itens={expiracao} total={comExpira.length} />
            </div>
          </div>
        </Figura>
        <Figura titulo="Titular do registro (RDAP)" nota="Organização com domínio em nome de pessoa física depende de uma pessoa para renovar e controlar o domínio.">
          <ListaBarras itens={titulares} total={rdap.length} faceta="titular" {...p} />
        </Figura>
        <Figura titulo="Idade do site: primeiro registro no Wayback" nota={`${semRegistro} domínio(s) sem registro no arquivo.`}>
          <ListaBarras itens={idades} total={wb.length} faceta="idade" {...p} />
        </Figura>
        <Figura
          largo
          titulo="Exposição de rede, agregada por setor (InternetDB)"
          nota={
            <>
              Portas além de 80/443 e número de CVEs associados ao IP, segundo a base pública InternetDB (Shodan), sem nenhuma varredura
              nossa. Mostrado só em agregado: não listamos domínios com portas ou vulnerabilidades<Nota n={9} />.
              {rep.length > 0 && <> Reputação: {listados} de {rep.length} domínios aparecem em alguma lista de bloqueio.</>}
            </>
          }
        >
          <div className="exposicao">
            <table className="tabela-agregada">
              <thead>
                <tr>
                  <th scope="col">Setor</th>
                  <th scope="col" className="num">Domínios com dados</th>
                  <th scope="col" className="num">Com portas além de 80/443</th>
                  <th scope="col" className="num">Com ao menos 1 CVE</th>
                  <th scope="col" className="num">CVEs (soma)</th>
                </tr>
              </thead>
              <tbody>
                {linhasExp.map((l) => (
                  <tr key={l.setor}>
                    <th scope="row">{nomeSetor(l.setor)}</th>
                    <td className="num">{l.n}</td>
                    {l.suprimido ? (
                      <td className="num suprimido" colSpan={3}>suprimido (menos de {MIN_CELULA} domínios)</td>
                    ) : (
                      <>
                        <td className="num">
                          {l.portas} <span className="pct">{fmtPct(l.portas, l.n)}</span>
                        </td>
                        <td className="num">
                          {l.cve} <span className="pct">{fmtPct(l.cve, l.n)}</span>
                        </td>
                        <td className="num">{fmtN(l.cves)}</td>
                      </>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
            <div>
              <p className="mini-titulo">Portas além de 80/443 (todas as organizações)</p>
              <ListaBarras itens={portasAgg} total={idb.length} vazio="Nenhuma porta além de 80/443." />
            </div>
          </div>
        </Figura>
      </div>
    </Secao>
  );
}

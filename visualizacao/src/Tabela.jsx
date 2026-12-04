import { Fragment, useMemo, useState } from 'react';
import { SETORES, STATUS, CLASSES_PQ, ehGrupoPQ, ehVersaoLegada } from './dados.js';

const COLUNAS = [
  { chave: 'dominio', rotulo: 'Domínio', valor: (d) => d.dominio },
  { chave: 'entidade', rotulo: 'Entidade', valor: (d) => d._nomeExibicao ?? '' },
  { chave: 'setor', rotulo: 'Setor', valor: (d) => SETORES[d._setor] ?? d._setor },
  { chave: 'status', rotulo: 'Status', valor: (d) => STATUS[d._status] ?? d._status },
  { chave: 'pq', rotulo: 'PQ', valor: (d) => ({ pq: 0, classico: 1, indeterminado: 2, sem_tls: 3 })[d._classePQ] },
  { chave: 'grupo', rotulo: 'Grupo negociado', valor: (d) => d._grupo ?? '' },
  { chave: 'versao', rotulo: 'Versão', valor: (d) => d.tls?.versao ?? '' },
  { chave: 'simetrica', rotulo: 'Cifra simétrica', valor: (d) => d.tls?.cifra_simetrica ?? '' },
  { chave: 'chave', rotulo: 'Chave cert.', valor: (d) => d.tls?.certificado?.chave ?? '' },
  { chave: 'hosp', rotulo: 'Hospedagem', valor: (d) => d._org ?? '' },
  { chave: 'dias', rotulo: 'Cert. (dias)', valor: (d) => d._dias ?? Number.POSITIVE_INFINITY, numerico: true },
];

function Selo({ classe, children, titulo }) {
  return (
    <span className={`selo selo-${classe}`} title={titulo}>
      {children}
    </span>
  );
}

function SeloPQ({ d }) {
  const icones = { pq: '●', classico: '◐', indeterminado: '?', sem_tls: '–' };
  const rotulos = { pq: 'Sim', classico: 'Não', indeterminado: 'Indet.', sem_tls: '—' };
  return (
    <Selo classe={d._classePQ} titulo={CLASSES_PQ[d._classePQ].rotulo}>
      <span aria-hidden="true">{icones[d._classePQ]}</span> {rotulos[d._classePQ]}
    </Selo>
  );
}

function SeloStatus({ status }) {
  const classe = status === 'ok' ? 'ok' : status === 'interceptado' ? 'interceptado' : 'falha';
  return <Selo classe={`st-${classe}`}>{status === 'interceptado' ? '⚠ ' : ''}{STATUS[status] ?? status}</Selo>;
}

const fmt = (v) => {
  if (v === null || v === undefined || v === '') return '—';
  if (v === true) return 'Sim';
  if (v === false) return 'Não';
  if (Array.isArray(v)) return v.length ? v.join(', ') : '—';
  return String(v);
};

function Campos({ titulo, pares }) {
  return (
    <div className="det-bloco">
      <h4>{titulo}</h4>
      <dl>
        {pares.map(([k, v, extra]) => (
          <Fragment key={k}>
            <dt>{k}</dt>
            <dd className={extra ?? ''}>{fmt(v)}</dd>
          </Fragment>
        ))}
      </dl>
    </div>
  );
}

function Detalhe({ d }) {
  const t = d.tls ?? {};
  const pq = t.pq ?? {};
  const c = t.certificado ?? {};
  return (
    <div className="detalhe">
      <Campos
        titulo="Identificação"
        pares={[
          ['Domínio', d.dominio],
          ['Host testado', d.host_testado],
          ['Razão social', d.entidade],
          ['Nome fantasia', d.nome_fantasia],
          ['CNPJ', d.cnpj],
          ['Setor', SETORES[d._setor] ?? d._setor],
          ['Categoria', d.categoria],
          ['CNAE', d.cnae],
          ['Fontes', d.fontes],
        ]}
      />
      <Campos
        titulo="DNS, hospedagem e site"
        pares={[
          ['DNS ok', d.dns?.ok],
          ['IPs', d.dns?.ips],
          ['ASN', d.hospedagem?.asn],
          ['Organização', d.hospedagem?.org],
          ['País', d.hospedagem?.pais],
          ['Site responde', d.site?.ok],
          ['HTTP status', d.site?.http_status],
          ['URL final', d.site?.url_final, 'quebra'],
          ['HTTP → HTTPS', d.site?.http_redireciona_https],
          ['HSTS', d.site?.hsts, 'quebra'],
        ]}
      />
      <Campos
        titulo="TLS e pós-quântico"
        pares={[
          ['Status', STATUS[t.status] ?? t.status],
          ['Erro', t.erro, t.erro ? 'quebra txt-critico' : ''],
          ['Suporta PQ (forçado)', pq.suporta === null || pq.suporta === undefined ? 'Indeterminado' : pq.suporta],
          ['Grupo negociado', pq.grupo_negociado, ehGrupoPQ(pq.grupo_negociado) ? 'txt-pq' : ''],
          ['Grupos PQ aceitos', pq.grupos_pq_aceitos],
          ['Versão', t.versao],
          ['Versões aceitas', t.versoes_aceitas, (t.versoes_aceitas ?? []).some(ehVersaoLegada) ? 'txt-critico' : ''],
          ['Suíte', t.cifra, 'quebra'],
          ['Cifra simétrica', t.cifra_simetrica],
          ['Hash', t.hash],
          ['Suíte TLS 1.2', t.cifra_tls12, 'quebra'],
          ['Assinatura handshake', t.assinatura_handshake],
        ]}
      />
      <Campos
        titulo="Certificado"
        pares={[
          ['Emissor', c.emissor, 'quebra'],
          ['Chave', c.chave],
          ['Assinatura', c.assinatura],
          ['Hash da assinatura', c.hash_assinatura],
          ['Válido até', c.valido_ate],
          ['Dias restantes', c.dias_restantes, c.dias_restantes != null && c.dias_restantes < 0 ? 'txt-critico' : ''],
          ['Verificação', c.verificacao, c.verificacao && c.verificacao !== 'ok' ? 'quebra txt-critico' : ''],
        ]}
      />
    </div>
  );
}

export default function Tabela({ dominios }) {
  const [busca, setBusca] = useState('');
  const [setor, setSetor] = useState('');
  const [pq, setPq] = useState('');
  const [status, setStatus] = useState('');
  const [ordem, setOrdem] = useState({ chave: 'pq', asc: true });
  const [aberto, setAberto] = useState(() => new Set());

  const setoresPresentes = useMemo(() => [...new Set(dominios.map((d) => d._setor))], [dominios]);
  const statusPresentes = useMemo(() => [...new Set(dominios.map((d) => d._status))], [dominios]);

  const filtrados = useMemo(() => {
    const q = busca.trim().toLowerCase();
    const col = COLUNAS.find((c) => c.chave === ordem.chave) ?? COLUNAS[0];
    return dominios
      .filter((d) => !setor || d._setor === setor)
      .filter((d) => {
        if (!pq) return true;
        if (pq === 'sim') return d._suporta === true;
        if (pq === 'nao') return d._suporta === false;
        return d._suporta === null;
      })
      .filter((d) => !status || d._status === status)
      .filter((d) => {
        if (!q) return true;
        return [d.dominio, d.host_testado, d.entidade, d.nome_fantasia, d.cnpj, d.categoria, d._org, d._asn, d._grupo]
          .filter(Boolean)
          .some((x) => String(x).toLowerCase().includes(q));
      })
      .sort((a, b) => {
        const va = col.valor(a);
        const vb = col.valor(b);
        let r = typeof va === 'number' && typeof vb === 'number' ? va - vb : String(va).localeCompare(String(vb), 'pt-BR', { numeric: true });
        if (r === 0) r = a.dominio.localeCompare(b.dominio);
        return ordem.asc ? r : -r;
      });
  }, [dominios, busca, setor, pq, status, ordem]);

  const alternar = (dom) =>
    setAberto((s) => {
      const n = new Set(s);
      if (n.has(dom)) n.delete(dom);
      else n.add(dom);
      return n;
    });

  const ordenar = (chave) => setOrdem((o) => (o.chave === chave ? { chave, asc: !o.asc } : { chave, asc: true }));
  const limpar = () => {
    setBusca('');
    setSetor('');
    setPq('');
    setStatus('');
  };
  const temFiltro = busca || setor || pq || status;

  return (
    <section className="secao" id="dominios" aria-labelledby="titulo-tab">
      <h2 id="titulo-tab">Todos os domínios</h2>
      <div className="filtros" role="search">
        <label className="campo campo-busca">
          <span>Buscar</span>
          <input type="search" value={busca} onChange={(e) => setBusca(e.target.value)} placeholder="domínio, razão social, nome fantasia, CNPJ, provedor…" />
        </label>
        <label className="campo">
          <span>Setor</span>
          <select value={setor} onChange={(e) => setSetor(e.target.value)}>
            <option value="">Todos</option>
            {setoresPresentes.map((s) => (
              <option key={s} value={s}>
                {SETORES[s] ?? s}
              </option>
            ))}
          </select>
        </label>
        <label className="campo">
          <span>Suporte PQ</span>
          <select value={pq} onChange={(e) => setPq(e.target.value)}>
            <option value="">Todos</option>
            <option value="sim">Sim</option>
            <option value="nao">Não</option>
            <option value="desconhecido">Desconhecido / sem TLS</option>
          </select>
        </label>
        <label className="campo">
          <span>Status</span>
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Todos</option>
            {statusPresentes.map((s) => (
              <option key={s} value={s}>
                {STATUS[s] ?? s}
              </option>
            ))}
          </select>
        </label>
        <div className="filtros-info">
          <span aria-live="polite">
            {filtrados.length} de {dominios.length}
          </span>
          {temFiltro && (
            <button type="button" className="botao-link" onClick={limpar}>
              Limpar filtros
            </button>
          )}
        </div>
      </div>

      <div className="tabela-rolagem">
        <table className="tabela">
          <thead>
            <tr>
              <th scope="col" className="col-exp">
                <span className="sr">Detalhes</span>
              </th>
              {COLUNAS.map((c) => {
                const ativo = ordem.chave === c.chave;
                return (
                  <th key={c.chave} scope="col" aria-sort={ativo ? (ordem.asc ? 'ascending' : 'descending') : 'none'} className={c.numerico ? 'num' : ''}>
                    <button type="button" className="ordenar" onClick={() => ordenar(c.chave)}>
                      {c.rotulo}
                      <span className="seta" aria-hidden="true">
                        {ativo ? (ordem.asc ? '▲' : '▼') : '↕'}
                      </span>
                    </button>
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {filtrados.length === 0 && (
              <tr>
                <td colSpan={COLUNAS.length + 1} className="vazio">
                  Nenhum domínio corresponde aos filtros.
                </td>
              </tr>
            )}
            {filtrados.map((d) => {
              const exp = aberto.has(d.dominio);
              const idDet = `det-${d.dominio}`;
              return (
                <Fragment key={d.dominio}>
                  <tr className={`linha ${exp ? 'aberta' : ''} ${d._status === 'interceptado' ? 'linha-interceptada' : ''}`} onClick={() => alternar(d.dominio)}>
                    <td className="col-exp">
                      <button
                        type="button"
                        className="expandir"
                        aria-expanded={exp}
                        aria-controls={idDet}
                        aria-label={`${exp ? 'Ocultar' : 'Mostrar'} detalhes de ${d.dominio}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          alternar(d.dominio);
                        }}
                      >
                        {exp ? '−' : '+'}
                      </button>
                    </td>
                    <td className="mono forte">{d.dominio}</td>
                    <td className="entidade">{d._nomeExibicao ?? '—'}</td>
                    <td>{SETORES[d._setor] ?? d._setor}</td>
                    <td>
                      <SeloStatus status={d._status} />
                    </td>
                    <td>
                      <SeloPQ d={d} />
                    </td>
                    <td className={`mono ${ehGrupoPQ(d._grupo) ? 'txt-pq' : ''}`}>{d._okTls ? d._grupo ?? '—' : '—'}</td>
                    <td className={`nw ${d._legado ? 'txt-critico' : ''}`} title={d._legado ? `Aceita também: ${d._versoes.join(', ')}` : undefined}>
                      {d.tls?.versao ?? '—'}
                      {d._legado && <span aria-label="aceita TLS 1.0/1.1" title="Aceita TLS 1.0/1.1"> ⚠</span>}
                    </td>
                    <td className="mono nw">{d.tls?.cifra_simetrica ?? '—'}</td>
                    <td className="nw">{d.tls?.certificado?.chave ?? '—'}</td>
                    <td className="hosp" title={d._asn ?? undefined}>{d._org ?? '—'}</td>
                    <td className={`num ${d._dias != null && d._dias < 0 ? 'txt-critico' : ''}`}>{d._dias ?? '—'}</td>
                  </tr>
                  {exp && (
                    <tr className="linha-detalhe" id={idDet}>
                      <td colSpan={COLUNAS.length + 1}>
                        <Detalhe d={d} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
}

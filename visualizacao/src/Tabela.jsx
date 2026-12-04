import { useEffect, useMemo, useRef, useState } from 'react';
import { SETORES, STATUS, CLASSES_PQ, ORDEM_CLASSES, VALIDACAO, ORDEM_VALIDACAO, ehGrupoPQ } from './dados.js';

const COLUNAS = [
  { chave: 'dominio', rotulo: 'Domínio e entidade', valor: (d) => d.dominio },
  { chave: 'validacao', rotulo: 'Validação', valor: (d) => ORDEM_VALIDACAO.indexOf(d._validacao) * 1000 - (d.validacao?.pontuacao ?? 0) },
  { chave: 'setor', rotulo: 'Setor', valor: (d) => SETORES[d._setor] ?? d._setor },
  { chave: 'pq', rotulo: 'PQ', valor: (d) => ORDEM_CLASSES.indexOf(d._classePQ) },
  { chave: 'grupo', rotulo: 'Grupo negociado', valor: (d) => (d._okTls ? d._grupo ?? '' : '') },
  { chave: 'versao', rotulo: 'Versão', valor: (d) => d.tls?.versao ?? '' },
  { chave: 'hosp', rotulo: 'Hospedagem', valor: (d) => d._org ?? '' },
];

export function SeloPQ({ classe }) {
  return (
    <span className={`selo selo-${classe}`}>
      <span className="selo-ponto" aria-hidden="true" />
      {CLASSES_PQ[classe].curto}
    </span>
  );
}

export function SeloValidacao({ d }) {
  const v = d._validacao;
  return (
    <span className={`selo-val val-${v}`} title={`${VALIDACAO[v].rotulo}${d.validacao?.pontuacao != null ? ` · pontuação ${d.validacao.pontuacao}` : ''}`}>
      {VALIDACAO[v].curto}
      {d.validacao?.pontuacao != null && <span className="val-pts">{d.validacao.pontuacao}</span>}
    </span>
  );
}

export default function Tabela({ dominios, total, busca, aoBuscar, filtros, aoFiltrar, destacado, aoDestacar, aoAbrir, aberto }) {
  const [ordem, setOrdem] = useState({ chave: 'pq', asc: true });
  const corpo = useRef(null);

  const ordenados = useMemo(() => {
    const col = COLUNAS.find((c) => c.chave === ordem.chave) ?? COLUNAS[0];
    return [...dominios].sort((a, b) => {
      const va = col.valor(a);
      const vb = col.valor(b);
      let r = typeof va === 'number' && typeof vb === 'number' ? va - vb : String(va).localeCompare(String(vb), 'pt-BR', { numeric: true });
      if (r === 0) r = a.dominio.localeCompare(b.dominio);
      return ordem.asc ? r : -r;
    });
  }, [dominios, ordem]);

  // Destaque vindo do mapa: rola a linha para a vista dentro da tabela, sem mexer na página.
  useEffect(() => {
    if (!destacado || !corpo.current) return;
    const linha = corpo.current.querySelector(`[data-dominio="${CSS.escape(destacado)}"]`);
    const caixa = corpo.current.closest('.tabela-rolagem');
    if (linha && caixa) {
      const lt = linha.offsetTop;
      if (lt < caixa.scrollTop + 40 || lt > caixa.scrollTop + caixa.clientHeight - 60) {
        caixa.scrollTo({ top: lt - caixa.clientHeight / 2, behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
      }
    }
  }, [destacado]);

  const ordenar = (chave) => setOrdem((o) => (o.chave === chave ? { chave, asc: !o.asc } : { chave, asc: true }));
  const selecionar = (chave, valor) => {
    if (!valor) {
      if (filtros[chave] !== undefined) aoFiltrar(chave, filtros[chave]);
    } else if (filtros[chave] !== valor) aoFiltrar(chave, valor);
  };

  return (
    <div className="tabela-bloco">
      <div className="filtros" role="search">
        <label className="campo campo-busca">
          <span>Buscar</span>
          <input type="search" value={busca} onChange={(e) => aoBuscar(e.target.value)} placeholder="domínio, razão social, fantasia, CNPJ, bairro…" />
        </label>
        <label className="campo">
          <span>Setor</span>
          <select value={filtros.setor ?? ''} onChange={(e) => selecionar('setor', e.target.value)}>
            <option value="">todos</option>
            {Object.entries(SETORES).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="campo">
          <span>Situação PQ</span>
          <select value={filtros.classe ?? ''} onChange={(e) => selecionar('classe', e.target.value)}>
            <option value="">todas</option>
            {ORDEM_CLASSES.map((k) => (
              <option key={k} value={k}>
                {CLASSES_PQ[k].rotulo}
              </option>
            ))}
          </select>
        </label>
        <label className="campo">
          <span>Validação</span>
          <select value={filtros.validacao ?? ''} onChange={(e) => selecionar('validacao', e.target.value)}>
            <option value="">base atual</option>
            {ORDEM_VALIDACAO.map((k) => (
              <option key={k} value={k}>
                {VALIDACAO[k].rotulo}
              </option>
            ))}
          </select>
        </label>
        <label className="campo">
          <span>Status</span>
          <select value={filtros.status ?? ''} onChange={(e) => selecionar('status', e.target.value)}>
            <option value="">todos</option>
            {Object.entries(STATUS).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
      </div>
      <p className="contagem" aria-live="polite">
        {dominios.length === total ? `${total} domínios` : `${dominios.length} de ${total} domínios`}
      </p>

      <div className="tabela-rolagem">
        <table className="tabela">
          <thead>
            <tr>
              {COLUNAS.map((c) => {
                const ativo = ordem.chave === c.chave;
                return (
                  <th key={c.chave} scope="col" className={c.chave === 'hosp' ? 'c-hosp' : undefined} aria-sort={ativo ? (ordem.asc ? 'ascending' : 'descending') : 'none'}>
                    <button type="button" className="ordenar" onClick={() => ordenar(c.chave)}>
                      {c.rotulo}
                      <span className="seta" aria-hidden="true">
                        {ativo ? (ordem.asc ? '↑' : '↓') : ''}
                      </span>
                    </button>
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody ref={corpo}>
            {ordenados.length === 0 && (
              <tr>
                <td colSpan={COLUNAS.length} className="vazio">
                  Nenhum domínio corresponde aos filtros.
                </td>
              </tr>
            )}
            {ordenados.map((d) => (
              <tr
                key={d.dominio}
                data-dominio={d.dominio}
                data-local={d._pos ? '1' : '0'}
                className={`linha ${destacado === d.dominio ? 'destacada' : ''} ${aberto === d.dominio ? 'aberta' : ''} ${d._status === 'interceptado' ? 'interceptada' : ''} ${d._validacao === 'descartado' ? 'descartada' : ''}`}
                onMouseEnter={() => aoDestacar(d.dominio)}
                onMouseLeave={() => aoDestacar(null)}
                onClick={() => aoAbrir(d.dominio)}
              >
                <td className="c-dominio">
                  <button
                    type="button"
                    className="abrir"
                    onClick={(e) => {
                      e.stopPropagation();
                      aoAbrir(d.dominio);
                    }}
                    onFocus={() => aoDestacar(d.dominio)}
                    onBlur={() => aoDestacar(null)}
                  >
                    {d.dominio}
                  </button>
                  <span className="entidade">{d._nomeExibicao ?? '—'}</span>
                </td>
                <td>
                  <SeloValidacao d={d} />
                </td>
                <td>{SETORES[d._setor] ?? d._setor}</td>
                <td>
                  <SeloPQ classe={d._classePQ} />
                  {!d._okTls && <span className="status-mini">{STATUS[d._status] ?? d._status}</span>}
                </td>
                <td className={`mono ${ehGrupoPQ(d._grupo) && d._okTls ? 'txt-pq' : ''}`}>{d._okTls ? d._grupo ?? '—' : '—'}</td>
                <td className={`mono nw ${d._legado ? 'txt-critico' : ''}`}>
                  {d.tls?.versao ?? '—'}
                  {d._legado && <span title="Também aceita TLS 1.0/1.1"> !</span>}
                </td>
                <td className="c-hosp">{d._org ?? '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

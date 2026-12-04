// Gráficos em HTML/CSS: listas de barras e barras 100% empilhadas, clicáveis (filtro cruzado),
// com rótulos diretos e crescimento ao entrar na tela.
import { useEffect, useRef, useState } from 'react';
import { fmtPct, fmtN, CLASSES_PQ, ORDEM_CLASSES } from './dados.js';
import { FACETAS } from './filtros.js';
import { useRevelar } from './movimento.js';

// Numeração automática por contador CSS (.figura → counter fig), na ordem do documento.
export function Figura({ titulo, nota, children, largo = false, className = '' }) {
  return (
    <figure className={`figura ${largo ? 'larga' : ''} ${className}`}>
      <figcaption>
        <span className="fig-num">Fig.</span>
        <span className="fig-titulo">{titulo}</span>
      </figcaption>
      {children}
      {nota && <p className="fig-nota">{nota}</p>}
    </figure>
  );
}

/**
 * Lista de barras horizontais. Cada item: { rotulo (valor da faceta), exibir?, valor, cor?, fraco?, sub? }.
 * Com `faceta`, cada linha vira um botão que liga/desliga o filtro cruzado.
 */
// `proporcional`: comprimento = parcela da base (para listas de cobertura, em que os itens não somam 100%).
export function ListaBarras({ itens, total, faceta, filtros = {}, aoFiltrar, vazio = 'Sem dados.', max: maxItens = 12, empilhar = false, proporcional = false }) {
  const [ref, visivel] = useRevelar();
  if (!itens.length) return <p className="vazio">{vazio}</p>;
  let visiveis = itens;
  if (itens.length > maxItens) {
    const resto = itens.slice(maxItens - 1);
    visiveis = [
      ...itens.slice(0, maxItens - 1),
      { rotulo: `__outros`, exibir: `Outros (${resto.length})`, valor: resto.reduce((s, i) => s + i.valor, 0), cor: 'var(--tinta-3)', dica: resto.map((r) => `${r.exibir ?? r.rotulo}: ${r.valor}`).join('\n'), naoFiltra: true },
    ];
  }
  const max = Math.max(...visiveis.map((i) => i.valor), 1);
  const ativo = faceta ? filtros[faceta] : undefined;
  const mono = faceta ? FACETAS[faceta]?.mono : false;
  return (
    <ul ref={ref} className={`lista-barras ${empilhar ? 'empilhar' : ''} ${visivel ? 'revelada' : ''} ${ativo !== undefined ? 'com-selecao' : ''}`}>
      {visiveis.map((i, n) => {
        const nome = i.exibir ?? i.rotulo;
        const base = i.total ?? total;
        const p = fmtPct(i.valor, base);
        const clicavel = faceta && aoFiltrar && !i.naoFiltra;
        const selecionado = ativo !== undefined && ativo === i.rotulo;
        const dica = `${nome}: ${fmtN(i.valor)} de ${fmtN(base)} (${p})${i.fraco ? ' — obsoleto ou fraco' : ''}${i.dica ? `\n${i.dica}` : ''}${clicavel ? `\nClique para ${selecionado ? 'remover o filtro' : 'filtrar tabela e mapa'}` : ''}`;
        const conteudo = (
          <>
            <span className={`rotulo ${mono ? 'mono' : ''}`}>
              {i.fraco && <span className="marca-fraco" aria-hidden="true">!</span>}
              {nome}
              {i.sub && <span className="sub">{i.sub}</span>}
            </span>
            <span className="trilho" aria-hidden="true">
              <span
                className="barra"
                style={{
                  '--w': `${Math.max((100 * i.valor) / (proporcional ? Math.max(base, 1) : max), i.valor > 0 ? 1.2 : 0)}%`,
                  '--atraso': `${Math.min(n, 10) * 45}ms`,
                  background: i.fraco ? 'var(--critico)' : i.cor ?? 'var(--tinta-2)',
                }}
              />
            </span>
            <span className="valor">
              {fmtN(i.valor)}
              <span className="pct">{p}</span>
            </span>
          </>
        );
        return (
          <li key={i.rotulo} className={`${i.fraco ? 'fraco' : ''} ${selecionado ? 'selecionado' : ''}`}>
            {clicavel ? (
              <button type="button" className="linha-barra" aria-pressed={selecionado} data-dica={dica} onClick={() => aoFiltrar(faceta, i.rotulo)}>
                {conteudo}
              </button>
            ) : (
              <div className="linha-barra" tabIndex={0} data-dica={dica}>
                {conteudo}
              </div>
            )}
          </li>
        );
      })}
    </ul>
  );
}

export function segmentosPQ(dist) {
  return ORDEM_CLASSES.map((k) => ({ chave: k, rotulo: CLASSES_PQ[k].rotulo, valor: dist[k], cor: CLASSES_PQ[k].cor, textura: k === 'sem_tls' }));
}

/**
 * Barra 100% empilhada; cada segmento é clicável (aoClicar(segmento)).
 * Com `rotulosDiretos`, escreve o nome de cada segmento logo abaixo dele (sem caixa de legenda).
 */
export function BarraEmpilhada({ segmentos, rotulo, direita, fina = false, aoClicar, selecionado, rotulosDiretos = false, contexto = '' }) {
  const [ref, visivel] = useRevelar();
  const total = segmentos.reduce((s, x) => s + x.valor, 0);
  const visiveis = segmentos.filter((s) => s.valor > 0);
  return (
    <div ref={ref} className={`empilhada ${fina ? 'fina' : ''} ${visivel ? 'revelada' : ''}`}>
      {rotulo && <div className="emp-rotulo">{rotulo}</div>}
      <div className="emp-linha">
        <div className="emp-trilho">
          {total === 0 && <span className="vazio">sem domínios</span>}
          {visiveis.map((s, n) => {
            const largura = (100 * s.valor) / total;
            const ativo = selecionado === s.chave;
            const dica = `${contexto ? `${contexto} — ` : ''}${s.rotulo}: ${fmtN(s.valor)} de ${fmtN(total)} (${fmtPct(s.valor, total)})${aoClicar ? `\nClique para ${ativo ? 'remover o filtro' : 'filtrar'}` : ''}`;
            const props = {
              className: `emp-seg seg-${s.chave} ${s.textura ? 'textura' : ''} ${ativo ? 'ativo' : ''} ${selecionado && !ativo ? 'apagado' : ''}`,
              style: { '--w': `${largura}%`, '--atraso': `${n * 70}ms`, background: s.cor },
              'data-dica': dica,
            };
            const num = largura >= 7 && !fina ? <span className="emp-num">{s.valor}</span> : null;
            return aoClicar ? (
              <button key={s.chave} type="button" {...props} aria-pressed={ativo} aria-label={dica} onClick={() => aoClicar(s)}>
                {num}
              </button>
            ) : (
              <span key={s.chave} {...props} tabIndex={0} aria-label={dica}>
                {num}
              </span>
            );
          })}
        </div>
        {direita != null && <div className="emp-direita">{direita}</div>}
      </div>
      {rotulosDiretos && <RotulosDiretos segmentos={visiveis} total={total} />}
    </div>
  );
}

// Rótulos posicionados sob o centro de cada segmento; os que colidiriam descem uma linha.
function RotulosDiretos({ segmentos, total }) {
  const ref = useRef(null);
  const [largura, setLargura] = useState(0);
  useEffect(() => {
    if (!ref.current) return undefined;
    const ro = new ResizeObserver(([e]) => setLargura(e.contentRect.width));
    ro.observe(ref.current);
    return () => ro.disconnect();
  }, []);
  const linhasFim = [];
  let acumulado = 0;
  const itens = segmentos.map((s) => {
    const inicio = acumulado;
    acumulado += s.valor;
    const centro = ((inicio + s.valor / 2) / total) * largura;
    const texto = `${s.rotulo} ${s.valor}`;
    const w = texto.length * 6.6 + 14;
    let x = Math.min(Math.max(0, centro - w / 2), Math.max(0, largura - w));
    let linha = linhasFim.findIndex((fim) => fim + 6 <= x);
    if (linha === -1) {
      linha = linhasFim.length;
      linhasFim.push(0);
    }
    linhasFim[linha] = x + w;
    return { ...s, x, linha, centro };
  });
  const nLinhas = Math.max(1, linhasFim.length);
  return (
    <div ref={ref} className="rotulos-diretos" style={{ height: `${nLinhas * 20 + 8}px` }} aria-hidden="true">
      {largura > 0 &&
        itens.map((s) => (
          <span key={s.chave} className="rd-item" style={{ left: `${s.x}px`, top: `${s.linha * 20 + 8}px` }}>
            <span className="rd-tique" style={{ left: `${s.centro - s.x}px`, top: `-${s.linha * 20 + 8}px`, height: `${s.linha * 20 + 8}px` }} />
            <span className={`rd-texto rd-${s.chave}`}>{s.rotulo}</span> <strong>{s.valor}</strong>
          </span>
        ))}
    </div>
  );
}

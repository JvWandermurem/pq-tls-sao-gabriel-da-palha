// Gráficos em HTML/CSS puro: barras horizontais e barras 100% empilhadas.
import { fmtPct, CLASSES_PQ, ORDEM_CLASSES } from './dados.js';

const fmtN = (n) => n.toLocaleString('pt-BR');

export function Legenda({ itens }) {
  return (
    <ul className="legenda" aria-label="Legenda">
      {itens.map((i) => (
        <li key={i.rotulo}>
          <span className={`amostra ${i.textura ? 'textura' : ''}`} style={{ background: i.cor }} aria-hidden="true" />
          {i.rotulo}
        </li>
      ))}
    </ul>
  );
}

export const LEGENDA_PQ = ORDEM_CLASSES.map((k) => ({ rotulo: CLASSES_PQ[k].rotulo, cor: CLASSES_PQ[k].cor, textura: k === 'sem_tls' }));

/**
 * Lista de barras horizontais.
 * itens: [{ rotulo, valor, cor?, fraco?, dica?, sub? }]
 * total: denominador do percentual.
 */
export function ListaBarras({ itens, total, vazio = 'Sem dados.', max: maxItens = 12, rotuloLargo = false }) {
  if (!itens.length) return <p className="vazio">{vazio}</p>;
  let visiveis = itens;
  if (itens.length > maxItens) {
    const resto = itens.slice(maxItens - 1);
    visiveis = [
      ...itens.slice(0, maxItens - 1),
      { rotulo: `Outros (${resto.length})`, valor: resto.reduce((s, i) => s + i.valor, 0), cor: 'var(--barra-outros)', dica: resto.map((r) => `${r.rotulo}: ${r.valor}`).join('\n') },
    ];
  }
  const max = Math.max(...visiveis.map((i) => i.valor), 1);
  return (
    <ul className={`lista-barras ${rotuloLargo ? 'rotulo-largo' : ''}`}>
      {visiveis.map((i) => {
        const p = fmtPct(i.valor, total);
        const dica = `${i.rotulo}: ${fmtN(i.valor)} de ${fmtN(total)} (${p})${i.fraco ? ' — obsoleto/fraco' : ''}${i.dica ? `\n${i.dica}` : ''}`;
        return (
          <li key={i.rotulo} className={i.fraco ? 'fraco' : ''} tabIndex={0} data-dica={dica} aria-label={dica}>
            <span className="rotulo" title={i.rotulo}>
              {i.fraco && <span className="icone-alerta" aria-hidden="true">⚠</span>}
              {i.rotulo}
              {i.sub && <span className="sub">{i.sub}</span>}
            </span>
            <span className="trilho" aria-hidden="true">
              <span
                className="barra"
                style={{
                  width: `${Math.max((100 * i.valor) / max, i.valor > 0 ? 1.5 : 0)}%`,
                  background: i.fraco ? 'var(--critico)' : i.cor ?? 'var(--barra)',
                }}
              />
            </span>
            <span className="valor">
              {fmtN(i.valor)} <span className="pct">{p}</span>
            </span>
          </li>
        );
      })}
    </ul>
  );
}

/**
 * Barra 100% empilhada.
 * segmentos: [{ chave, rotulo, valor, cor, textura? }]
 */
export function BarraEmpilhada({ segmentos, rotulo, direita, alturaFina = false }) {
  const total = segmentos.reduce((s, x) => s + x.valor, 0);
  return (
    <div className={`empilhada ${alturaFina ? 'fina' : ''}`}>
      {rotulo && <div className="emp-rotulo">{rotulo}</div>}
      <div className="emp-linha">
        <div className="emp-trilho" role="img" aria-label={`${rotulo ?? ''}: ${segmentos.map((s) => `${s.rotulo} ${s.valor}`).join(', ')}`}>
          {total === 0 && <span className="emp-vazio">sem domínios</span>}
          {segmentos
            .filter((s) => s.valor > 0)
            .map((s) => {
              const largura = (100 * s.valor) / total;
              const dica = `${rotulo ? `${rotulo} — ` : ''}${s.rotulo}: ${fmtN(s.valor)} de ${fmtN(total)} (${fmtPct(s.valor, total)})`;
              return (
                <span
                  key={s.chave ?? s.rotulo}
                  className={`emp-seg seg-${s.chave} ${s.textura ? 'textura' : ''}`}
                  style={{ width: `${largura}%`, background: s.cor }}
                  tabIndex={0}
                  data-dica={dica}
                  aria-label={dica}
                >
                  {largura >= 9 && !alturaFina && <span className="emp-num">{s.valor}</span>}
                </span>
              );
            })}
        </div>
        {direita != null && <div className="emp-direita">{direita}</div>}
      </div>
    </div>
  );
}

export function segmentosPQ(dist) {
  return ORDEM_CLASSES.map((k) => ({ chave: k, rotulo: CLASSES_PQ[k].rotulo, valor: dist[k], cor: CLASSES_PQ[k].cor, textura: k === 'sem_tls' }));
}

// Mapa de São Gabriel da Palha: domínios testados (cor = situação PQ) sobre o contexto de
// todos os estabelecimentos ativos (pontos anônimos, cor = tem ou não domínio próprio).
import { useEffect, useMemo, useRef, useState } from 'react';
import L from 'leaflet';
import { MapContainer, TileLayer, CircleMarker, Tooltip, useMap } from 'react-leaflet';
import 'leaflet/dist/leaflet.css';
import { CLASSES_PQ, ORDEM_CLASSES, PRECISAO, fmtN, fmtPct, espalhar } from './dados.js';

const CENTRO = [-19.0186, -40.5365];
const NOMES_COR = ['--pq', '--classico', '--indeterminado', '--sem-tls', '--ctx-site', '--ctx-sem', '--papel', '--tinta'];

// Leaflet desenha em SVG/canvas com cores literais: lê os tokens CSS e acompanha a troca de tema.
function useCores() {
  const ler = () => {
    const cs = getComputedStyle(document.documentElement);
    return Object.fromEntries(NOMES_COR.map((n) => [n, cs.getPropertyValue(n).trim() || '#888']));
  };
  const [cores, setCores] = useState(ler);
  useEffect(() => {
    const atualizar = () => setCores(ler());
    const mo = new MutationObserver(atualizar);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener('change', atualizar);
    return () => {
      mo.disconnect();
      mq.removeEventListener('change', atualizar);
    };
  }, []);
  return cores;
}

const COR_CLASSE = { pq: '--pq', classico: '--classico', indeterminado: '--indeterminado', sem_tls: '--sem-tls' };

// Camada de contexto desenhada em canvas (milhares de pontos), criada de forma imperativa.
function CamadaContexto({ pontos, cores, exemplo }) {
  const map = useMap();
  useEffect(() => {
    const renderer = L.canvas({ padding: 0.3 });
    const grupo = L.layerGroup();
    pontos.forEach((p, i) => {
      if (!Number.isFinite(p.lat) || !Number.isFinite(p.lon)) return;
      // O 04_montar_resultados.py já espalha estes pontos (hash do CNPJ); o exemplo fictício não tem esse passo.
      const pos = exemplo ? espalhar(p.lat, p.lon, p.precisao, `${i}:${p.lat}:${p.lon}`) : [p.lat, p.lon];
      L.circleMarker(pos, {
        renderer,
        radius: p.tem_site ? 2.3 : 1.8,
        stroke: false,
        fillColor: p.tem_site ? cores['--ctx-site'] : cores['--ctx-sem'],
        fillOpacity: p.tem_site ? 0.75 : 0.45,
        interactive: false,
      }).addTo(grupo);
    });
    grupo.addTo(map);
    return () => {
      grupo.remove();
    };
  }, [map, pontos, cores, exemplo]);
  return null;
}

function Recentrar({ sinal }) {
  const map = useMap();
  useEffect(() => {
    if (sinal) map.setView(CENTRO, 14);
  }, [sinal, map]);
  return null;
}

export default function Mapa({ dominios, visiveis, empresas, destacado, aoDestacar, aoAbrir, temFiltro }) {
  const cores = useCores();
  const [verDominios, setVerDominios] = useState(true);
  const [verContexto, setVerContexto] = useState(true);
  const [recentrar, setRecentrar] = useState(0);
  const refs = useRef(new Map());

  const comPos = useMemo(() => dominios.filter((d) => d._pos), [dominios]);
  const semPos = dominios.length - comPos.length;
  const nVisiveis = comPos.filter((d) => visiveis.has(d.dominio)).length;

  const ctx = empresas?.pontos ?? [];
  const totalCtx = empresas?.total ?? ctx.length;
  const comSite = ctx.filter((p) => p.tem_site).length;

  // Destaque vindo da tabela: abre a dica do marcador correspondente.
  useEffect(() => {
    refs.current.forEach((m, dom) => {
      if (dom === destacado) {
        m.bringToFront();
        m.openTooltip();
      } else if (m.isTooltipOpen?.()) {
        m.closeTooltip();
      }
    });
  }, [destacado]);

  return (
    <div className="mapa-bloco">
      <div className="mapa-barra">
        <fieldset className="camadas">
          <legend className="sr">Camadas do mapa</legend>
          <label>
            <input type="checkbox" checked={verDominios} onChange={(e) => setVerDominios(e.target.checked)} />
            Domínios testados <span className="n">({temFiltro ? `${nVisiveis} de ${comPos.length}` : comPos.length})</span>
          </label>
          {empresas && (
            <label>
              <input type="checkbox" checked={verContexto} onChange={(e) => setVerContexto(e.target.checked)} />
              Todos os estabelecimentos <span className="n">({fmtN(totalCtx)})</span>
            </label>
          )}
        </fieldset>
        <button type="button" className="botao-texto" onClick={() => setRecentrar((n) => n + 1)}>
          Recentrar
        </button>
      </div>

      <div className="mapa-chave" aria-label="Chave de cores do mapa">
        {verDominios &&
          ORDEM_CLASSES.map((k) => (
            <span key={k} className="chave-item">
              <span className={`chave-ponto ${k === 'sem_tls' ? 'oco' : ''}`} style={{ '--c': CLASSES_PQ[k].cor }} aria-hidden="true" />
              {CLASSES_PQ[k].rotulo}
            </span>
          ))}
        {empresas && verContexto && (
          <>
            <span className="chave-item chave-sep">
              <span className="chave-ponto mini" style={{ '--c': 'var(--ctx-site)' }} aria-hidden="true" />
              estabelecimento com site
            </span>
            <span className="chave-item">
              <span className="chave-ponto mini" style={{ '--c': 'var(--ctx-sem)' }} aria-hidden="true" />
              sem site
            </span>
          </>
        )}
      </div>

      <div className="mapa-moldura">
        <MapContainer center={CENTRO} zoom={14} scrollWheelZoom={false} dragging={!L.Browser.mobile} className="mapa" attributionControl>
          <TileLayer
            url="https://tile.openstreetmap.org/{z}/{x}/{y}.png"
            maxZoom={19}
            attribution='&copy; <a href="https://www.openstreetmap.org/copyright">colaboradores do OpenStreetMap</a>'
          />
          <Recentrar sinal={recentrar} />
          {empresas && verContexto && <CamadaContexto pontos={ctx} cores={cores} exemplo={Boolean(empresas.exemplo || empresas._fonte?.includes('exemplo'))} />}
          {verDominios &&
            comPos.map((d) => {
              const ativo = visiveis.has(d.dominio);
              const real = destacado === d.dominio;
              const cor = cores[COR_CLASSE[d._classePQ]];
              const oco = d._classePQ === 'sem_tls';
              return (
                <CircleMarker
                  key={d.dominio}
                  center={d._pos}
                  className="marcador-dominio"
                  radius={real ? 11 : 7}
                  ref={(m) => {
                    if (m) refs.current.set(d.dominio, m);
                    else refs.current.delete(d.dominio);
                  }}
                  pathOptions={{
                    color: real ? cores['--tinta'] : oco ? cor : cores['--papel'],
                    weight: real ? 3 : oco ? 2.5 : 1.5,
                    fillColor: oco ? cores['--papel'] : cor,
                    fillOpacity: ativo ? (oco ? 0.9 : 0.95) : 0.12,
                    opacity: ativo ? 1 : 0.25,
                  }}
                  eventHandlers={{
                    mouseover: () => aoDestacar(d.dominio),
                    mouseout: () => aoDestacar(null),
                    click: () => aoAbrir(d.dominio),
                  }}
                >
                  <Tooltip direction="top" offset={[0, -8]} opacity={1} className="dica-mapa">
                    <strong>{d._nomeExibicao ?? d.dominio}</strong>
                    <span className="mono">{d.dominio}</span>
                    <span>
                      {CLASSES_PQ[d._classePQ].rotulo}
                      {d._okTls && d._grupo ? ` · ${d._grupo}` : ''}
                      {d.tls?.versao ? ` · ${d.tls.versao}` : ''}
                    </span>
                    <span className="dica-precisao">Localização: {PRECISAO[d.localizacao?.precisao] ?? 'precisão desconhecida'}</span>
                    <span className="dica-acao">Clique para ver o detalhe</span>
                  </Tooltip>
                </CircleMarker>
              );
            })}
        </MapContainer>
      </div>

      <p className="mapa-resumo">
        {empresas ? (
          <>
            <strong>{fmtN(comSite)} de {fmtN(totalCtx)}</strong> estabelecimentos ativos ({fmtPct(comSite, totalCtx)}) têm domínio próprio
            {empresas.exemplo || empresas._fonte?.includes('exemplo') ? ' — pontos de exemplo, fictícios' : ''}.{' '}
          </>
        ) : (
          <>Camada de estabelecimentos indisponível (sem <code>empresas_mapa.json</code>). </>
        )}
        {semPos > 0 && <>{semPos} domínio(s) sem localização não aparecem no mapa. </>}
        Posições aproximadas são espalhadas de forma determinística para não se empilharem<span className="ref-nota"><sup><a href="#nota-4">4</a></sup></span>.
      </p>
    </div>
  );
}

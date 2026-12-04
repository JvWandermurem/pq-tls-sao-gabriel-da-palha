import { useEffect, useMemo, useState } from 'react';
import { carregarResultados, normalizar, validar, fmtData, ARQUIVO_REAL } from './dados.js';
import { Indicadores, SecaoPQ, SecaoCripto, SecaoHospedagem } from './Secoes.jsx';
import Tabela from './Tabela.jsx';
import DicaFlutuante from './Dica.jsx';

const TEMAS = [
  { valor: 'auto', rotulo: 'Automático' },
  { valor: 'light', rotulo: 'Claro' },
  { valor: 'dark', rotulo: 'Escuro' },
];

function lerTema() {
  try {
    return localStorage.getItem('tema') ?? 'auto';
  } catch {
    return 'auto';
  }
}

function SeletorTema() {
  const [tema, setTema] = useState(lerTema);
  useEffect(() => {
    const raiz = document.documentElement;
    if (tema === 'auto') raiz.removeAttribute('data-theme');
    else raiz.setAttribute('data-theme', tema);
    try {
      localStorage.setItem('tema', tema);
    } catch {
      /* armazenamento indisponível: o tema vale só nesta visita */
    }
  }, [tema]);
  return (
    <label className="campo campo-tema">
      <span>Tema</span>
      <select value={tema} onChange={(e) => setTema(e.target.value)}>
        {TEMAS.map((t) => (
          <option key={t.valor} value={t.valor}>
            {t.rotulo}
          </option>
        ))}
      </select>
    </label>
  );
}

function AbrirArquivo({ aoCarregar }) {
  const [erro, setErro] = useState(null);
  return (
    <label className="botao-arquivo">
      Abrir outro JSON…
      <input
        type="file"
        accept="application/json,.json"
        onChange={async (e) => {
          const arq = e.target.files?.[0];
          if (!arq) return;
          try {
            const dados = JSON.parse(await arq.text());
            validar(dados, arq.name);
            setErro(null);
            aoCarregar({ dados, fonte: arq.name, exemplo: false });
          } catch (err) {
            setErro(err.message);
          }
          e.target.value = '';
        }}
      />
      {erro && <span className="erro-arquivo" role="alert">{erro}</span>}
    </label>
  );
}

function Cabecalho({ dados, fonte, exemplo, aoCarregar }) {
  const p = dados.ponto_de_medicao ?? {};
  return (
    <header className="cabecalho">
      <div className="cab-topo">
        <p className="sobretitulo">Levantamento de TLS pós-quântico · {dados.municipio ?? 'Município não informado'}</p>
        <div className="cab-acoes">
          <AbrirArquivo aoCarregar={aoCarregar} />
          <SeletorTema />
        </div>
      </div>
      <h1>Quem já protege a troca de chaves contra computadores quânticos?</h1>
      <p className="lead">
        Sites de organizações públicas e privadas de {dados.municipio ?? 'município'}: suporte a ML-KEM no TLS, versões, cifras, certificados e
        hospedagem.
      </p>
      <dl className="meta">
        <div>
          <dt>Coleta</dt>
          <dd>{fmtData(dados.gerado_em)}</dd>
        </div>
        <div>
          <dt>Ponto de medição</dt>
          <dd>{p.descricao ?? '—'}</dd>
        </div>
        <div>
          <dt>Cliente</dt>
          <dd>{p.openssl ?? '—'}</dd>
        </div>
        <div>
          <dt>Arquivo</dt>
          <dd>
            <code>{fonte}</code>
            {exemplo && <span className="selo selo-exemplo">dados de exemplo</span>}
          </dd>
        </div>
      </dl>
      {exemplo && (
        <p className="aviso-exemplo" role="status">
          <code>public/{ARQUIVO_REAL}</code> não foi encontrado; exibindo o arquivo de exemplo com dados <strong>fictícios</strong>. Rode{' '}
          <code>../03_scan_pqtls.py</code> para gerar os resultados reais.
        </p>
      )}
      {dados.metodologia && (
        <details className="metodologia">
          <summary>Metodologia</summary>
          <p>{dados.metodologia}</p>
        </details>
      )}
    </header>
  );
}

function AlertaInterceptacao({ dados, dominios }) {
  const interceptados = dominios.filter((d) => d._status === 'interceptado');
  const global = dados.ponto_de_medicao?.interceptacao_detectada === true;
  if (!global && interceptados.length === 0) return null;
  return (
    <div className="alerta" role="alert">
      <span className="alerta-icone" aria-hidden="true">⚠</span>
      <div>
        <strong>Resultados possivelmente inválidos: interceptação de TLS detectada.</strong>
        <p>
          {global
            ? 'O ponto de medição está atrás de um proxy que inspeciona TLS: quem respondeu aos handshakes foi o proxy, não os servidores reais. Nenhum número desta página descreve os sites medidos — repita a coleta de outra rede.'
            : `Em ${interceptados.length} domínio(s) quem respondeu foi um proxy de inspeção TLS, não o servidor real. Esses domínios foram excluídos das estatísticas de criptografia; trate os demais com cautela.`}
        </p>
        {interceptados.length > 0 && (
          <p className="alerta-lista">
            Interceptados: {interceptados.map((d) => <code key={d.dominio}>{d.dominio}</code>)}
          </p>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [estado, setEstado] = useState({ carregando: true });

  useEffect(() => {
    carregarResultados()
      .then((r) => setEstado({ carregando: false, ...r }))
      .catch((e) => setEstado({ carregando: false, erro: e.message }));
  }, []);

  const dominios = useMemo(() => (estado.dados ? estado.dados.dominios.map(normalizar) : []), [estado.dados]);

  if (estado.carregando) {
    return (
      <main className="pagina">
        <p className="carregando">Carregando resultados…</p>
      </main>
    );
  }
  if (estado.erro) {
    return (
      <main className="pagina">
        <div className="alerta" role="alert">
          <span className="alerta-icone" aria-hidden="true">⚠</span>
          <div>
            <strong>Não foi possível carregar os resultados.</strong>
            <p>
              Coloque <code>resultados.json</code> (ou <code>resultados.exemplo.json</code>) em <code>public/</code>. Detalhe: {estado.erro}
            </p>
            <AbrirArquivo aoCarregar={(r) => setEstado({ carregando: false, ...r })} />
          </div>
        </div>
      </main>
    );
  }

  return (
    <>
      {estado.exemplo && (
        <div className="faixa-exemplo" role="alert">
          <strong>DADOS DE EXEMPLO — rode o scanner para ver os resultados reais</strong>
          <span>
            Exibindo <code>resultados.exemplo.json</code> (TLS fictício). Gere <code>public/resultados.json</code> com{' '}
            <code>../03_scan_pqtls.py</code>.
          </span>
        </div>
      )}
      <main className="pagina">
        <Cabecalho {...estado} aoCarregar={(r) => setEstado({ carregando: false, ...r })} />
        <AlertaInterceptacao dados={estado.dados} dominios={dominios} />
        <nav className="sumario" aria-label="Seções">
          <a href="#pq">Proteção pós-quântica</a>
          <a href="#cripto">Criptografia e hash</a>
          <a href="#hospedagem">Hospedagem</a>
          <a href="#dominios">Domínios</a>
        </nav>
        {dominios.length === 0 ? (
          <p className="vazio">O arquivo não contém domínios.</p>
        ) : (
          <>
            <Indicadores dominios={dominios} />
            <SecaoPQ dominios={dominios} />
            <SecaoCripto dominios={dominios} />
            <SecaoHospedagem dominios={dominios} />
            <Tabela dominios={dominios} />
          </>
        )}
        <footer className="rodape">
          Domínios com status “interceptado”, “falha”, “sem HTTPS” ou “sem DNS” não entram nas estatísticas de criptografia. Percentuais
          de PQ usam como base os domínios com HTTPS válido.
        </footer>
      </main>
      <DicaFlutuante />
    </>
  );
}

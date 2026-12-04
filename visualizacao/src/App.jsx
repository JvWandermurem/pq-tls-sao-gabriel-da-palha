import { useCallback, useEffect, useMemo, useState } from 'react';
import { carregarResultados, carregarEmpresas, normalizar, validar, fmtData, fmtN, noEscopo, ARQUIVO_REAL } from './dados.js';
import { FACETAS, aplicarFiltros, rotuloValor } from './filtros.js';
import { Indicadores, SecaoPQ, SecaoCripto, SecaoHigiene, SecaoManutencao, SecaoHospedagem, Secao, Nota } from './Secoes.jsx';
import Tabela from './Tabela.jsx';
import Mapa from './Mapa.jsx';
import Painel from './Painel.jsx';
import DicaFlutuante from './Dica.jsx';

const TEMAS = [
  { valor: 'auto', rotulo: 'automático' },
  { valor: 'light', rotulo: 'claro' },
  { valor: 'dark', rotulo: 'escuro' },
];

// ?tema=claro|escuro força o tema sem gravar a preferência (útil para capturas de tela).
function temaDaUrl() {
  const t = new URLSearchParams(window.location.search).get('tema');
  return t === 'claro' ? 'light' : t === 'escuro' ? 'dark' : null;
}

function lerTema() {
  const daUrl = temaDaUrl();
  if (daUrl) return daUrl;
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
    if (temaDaUrl()) return;
    try {
      localStorage.setItem('tema', tema);
    } catch {
      /* sem armazenamento: vale só nesta visita */
    }
  }, [tema]);
  return (
    <label className="campo-inline">
      Tema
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
    <span className="abrir-arquivo">
      <label className="botao-texto">
        Abrir outro JSON
        <input
          type="file"
          accept="application/json,.json"
          className="sr"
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
      </label>
      {erro && (
        <span className="erro-arquivo" role="alert">
          {erro}
        </span>
      )}
    </span>
  );
}

function Cabecalho({ dados, fonte, exemplo, aoCarregar }) {
  const p = dados.ponto_de_medicao ?? {};
  return (
    <header className="cabecalho">
      <div className="cab-util">
        <span className="chapeu">Relatório técnico · Levantamento de TLS pós-quântico</span>
        <span className="cab-acoes">
          <AbrirArquivo aoCarregar={aoCarregar} />
          <SeletorTema />
        </span>
      </div>
      <h1>Quem já protege a troca de chaves contra computadores quânticos?</h1>
      <p className="linha-fina">
        Sites de organizações públicas e privadas de {dados.municipio ?? 'município não informado'}: suporte a ML-KEM no TLS, versões,
        cifras, certificados, higiene de DNS e e-mail, hospedagem e localização.
      </p>
      <dl className="ficha">
        <div>
          <dt>Município</dt>
          <dd>{dados.municipio ?? '—'}</dd>
        </div>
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
          <dd className="mono">{p.openssl ?? '—'}</dd>
        </div>
        <div>
          <dt>Arquivo</dt>
          <dd className="mono">
            {fonte}
            {exemplo && <span className="etiqueta-exemplo">exemplo</span>}
          </dd>
        </div>
      </dl>
    </header>
  );
}

function AlertaInterceptacao({ dados, dominios }) {
  const interceptados = dominios.filter((d) => d._status === 'interceptado');
  const global = dados.ponto_de_medicao?.interceptacao_detectada === true;
  if (!global && interceptados.length === 0) return null;
  return (
    <div className="alerta" role="alert">
      <p className="alerta-titulo">
        {global ? 'Resultados inválidos: a medição passou por um proxy que inspeciona TLS' : 'Interceptação de TLS em parte dos domínios'}
        <Nota n={3} />
      </p>
      <p>
        {global
          ? 'Quem respondeu aos handshakes foi o proxy, não os servidores reais. Nenhum número desta página descreve os sites medidos — repita a coleta de outra rede.'
          : `Em ${interceptados.length} domínio(s) quem respondeu foi um proxy de inspeção TLS, não o servidor real. Esses domínios ficam fora das estatísticas de criptografia; trate os demais com cautela.`}
      </p>
      {interceptados.length > 0 && (
        <p className="alerta-lista">
          {interceptados.map((d) => (
            <code key={d.dominio}>{d.dominio}</code>
          ))}
        </p>
      )}
    </div>
  );
}

function Escopo({ todos, escopo, temValidacao, incluir, aoIncluir, aoVerDescartados }) {
  const nNao = todos.filter((d) => d._validacao === 'nao_confirmado' || d._validacao === 'sem_validacao').length;
  const nDesc = todos.filter((d) => d._validacao === 'descartado').length;
  if (!temValidacao) {
    return (
      <div className="escopo escopo-aviso" role="note">
        <p>
          <strong>Este arquivo não traz validação de titularidade.</strong> Todos os {fmtN(todos.length)} domínios entram nas contas; não
          é possível afirmar que cada um pertence a uma organização do município<Nota n={7} />.
        </p>
      </div>
    );
  }
  return (
    <div className="escopo" role="group" aria-label="Base das estatísticas">
      <p>
        Base das estatísticas e do mapa: <strong>{fmtN(escopo.length)} domínios</strong> com titularidade{' '}
        {incluir ? 'confirmada, provável ou ainda não confirmada' : 'confirmada ou provável'}
        <Nota n={7} />.
      </p>
      <label className="escopo-controle">
        <input type="checkbox" checked={incluir} onChange={(e) => aoIncluir(e.target.checked)} disabled={!nNao} />
        incluir {fmtN(nNao)} não confirmado{nNao === 1 ? '' : 's'}
      </label>
      {nDesc > 0 && (
        <p className="escopo-desc">
          {fmtN(nDesc)} descartado{nDesc === 1 ? '' : 's'} nunca entra{nDesc === 1 ? '' : 'm'} nas contas —{' '}
          <button type="button" className="botao-texto" onClick={aoVerDescartados}>
            ver na tabela
          </button>
        </p>
      )}
    </div>
  );
}

function BarraFiltros({ filtros, busca, nFiltrados, total, aoRemover, aoLimparBusca, aoLimpar }) {
  const entradas = Object.entries(filtros);
  if (!entradas.length && !busca) return null;
  return (
    <div className="barra-filtros" role="region" aria-label="Filtros ativos">
      <span className="bf-rotulo">Filtro</span>
      <ul className="chips">
        {entradas.map(([k, v]) => (
          <li key={k}>
            <button type="button" className="chip" onClick={() => aoRemover(k)} aria-label={`Remover filtro ${FACETAS[k]?.rotulo}: ${rotuloValor(k, v)}`}>
              <span className="chip-chave">{FACETAS[k]?.rotulo ?? k}</span>
              <span className={FACETAS[k]?.mono ? 'mono' : ''}>{rotuloValor(k, v)}</span>
              <span className="chip-x" aria-hidden="true">×</span>
            </button>
          </li>
        ))}
        {busca && (
          <li>
            <button type="button" className="chip" onClick={aoLimparBusca} aria-label={`Remover busca ${busca}`}>
              <span className="chip-chave">Busca</span>“{busca}”<span className="chip-x" aria-hidden="true">×</span>
            </button>
          </li>
        )}
      </ul>
      <span className="bf-resultado">
        <strong>{nFiltrados}</strong> de {total} domínios · <a href="#onde">ver no mapa e na tabela</a>
      </span>
      <button type="button" className="botao-texto" onClick={aoLimpar}>
        limpar
      </button>
    </div>
  );
}

function Notas({ dados }) {
  return (
    <section className="notas" id="notas" aria-labelledby="t-notas">
      <h2 id="t-notas">Notas</h2>
      <ol>
        <li id="nota-1">
          <strong>Suporta × negocia.</strong> <em>Suporta</em>: o servidor completou um handshake em que o cliente ofereceu somente grupos
          PQ/híbridos (por exemplo X25519MLKEM768). <em>Negocia</em>: grupo escolhido quando o cliente oferece PQ primeiro e clássicos
          depois — o que o artigo de referência mediu e o que um navegador atual obtém. Um servidor pode suportar PQ e ainda preferir um
          grupo clássico.
        </li>
        <li id="nota-2">
          <strong>Bases dos percentuais.</strong> Percentuais de PQ, versão, cifra e certificado usam como base os domínios com HTTPS
          válido (<code>tls.status = ok</code>). Domínios com falha, sem HTTPS, sem DNS ou interceptados ficam fora dessas contas.
        </li>
        <li id="nota-3">
          <strong>Interceptação.</strong> Proxies corporativos de inspeção TLS terminam a conexão e apresentam um certificado próprio; o
          que se mede então é o proxy. O scanner marca esses casos como <code>interceptado</code>.
        </li>
        <li id="nota-4">
          <strong>Localização.</strong> Coordenadas vêm de geocodificação de endereços públicos (CNPJ e OpenStreetMap). Quando a precisão
          é só de rua, bairro ou município, o marcador é deslocado por um valor fixo derivado do CNPJ (até ~45 m, ~220 m e ~650 m) para
          não se sobrepor aos vizinhos; a dica de cada ponto informa a precisão. A camada de estabelecimentos não traz nomes.
        </li>
        <li id="nota-5">
          <strong>Coleta passiva.</strong> Registros DNS públicos e cabeçalhos de uma única requisição HTTP(S) à página inicial. Nada é
          testado além do que qualquer navegador ou servidor de e-mail consultaria.
        </li>
        <li id="nota-6">
          <strong>Metodologia declarada no arquivo.</strong> {dados.metodologia ?? 'não informada.'}
        </li>
        <li id="nota-7">
          <strong>Titularidade.</strong> Só afirmamos que um domínio é de uma organização do município com fonte validada. Cada
          domínio recebe evidências com peso (RDAP com o mesmo CNPJ, página que cita o CNPJ ou o município, link no portal oficial,
          domínio .gov.br, e-mail do cadastro CNPJ; e penalidades para domínios ou sistemas compartilhados). Pela pontuação, fica{' '}
          <em>confirmado</em>, <em>provável</em>, <em>não confirmado</em> ou <em>descartado</em>. As contas usam por padrão só
          confirmados e prováveis; descartados nunca entram, e aparecem só na tabela, com o filtro de validação.
        </li>
        <li id="nota-8">
          <strong>Porta 25.</strong> Muitas redes de acesso bloqueiam conexões de saída na porta 25 (SMTP). Quando a sondagem de um MX
          falha por bloqueio ou tempo esgotado, o resultado é tratado como indeterminado — a falha é da rede de medição, não do servidor.
        </li>
        <li id="nota-9">
          <strong>Ética de divulgação.</strong> Portas expostas e vulnerabilidades (CVEs), da base pública InternetDB, e o vencimento do
          registro do domínio (RDAP) são mostrados só em agregados — por faixa e por setor, com grupos de menos de 5 domínios unidos ou
          suprimidos. Não aparecem por domínio na figura, no painel de detalhe, na tabela nem nos filtros, para não apontar alvos (um
          domínio vencido pode ser registrado por terceiros). De listas de reputação mostra-se só o total.
        </li>
      </ol>
      <p className="creditos">
        Mapa: dados e blocos © colaboradores do <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>, licença ODbL.
      </p>
    </section>
  );
}

export default function App() {
  const [estado, setEstado] = useState({ carregando: true });
  const [empresas, setEmpresas] = useState(null);
  const [filtros, setFiltros] = useState({});
  const [busca, setBusca] = useState('');
  const [destacado, setDestacado] = useState(null);
  const [aberto, setAberto] = useState(null);
  const [incluirNC, setIncluirNC] = useState(false);

  useEffect(() => {
    carregarResultados()
      .then((r) => {
        setEstado({ carregando: false, ...r });
        return carregarEmpresas(r.exemplo);
      })
      .then((e) => setEmpresas(e ?? null))
      .catch((e) => setEstado({ carregando: false, erro: e.message }));
  }, []);

  const dominios = useMemo(() => (estado.dados ? estado.dados.dominios.map(normalizar) : []), [estado.dados]);
  // Escopo: estatísticas e mapa só com titularidade validada (ver nota 7).
  const temValidacao = useMemo(() => dominios.some((d) => d._validacao !== 'sem_validacao'), [dominios]);
  const incluir = incluirNC || !temValidacao;
  const escopo = useMemo(() => dominios.filter((d) => noEscopo(d, incluir)), [dominios, incluir]);
  // A tabela segue o escopo; com o filtro de validação ativo, mostra qualquer domínio (inclusive descartados).
  const baseTabela = filtros.validacao ? dominios : escopo;
  const filtrados = useMemo(() => aplicarFiltros(baseTabela, filtros, busca), [baseTabela, filtros, busca]);
  const visiveis = useMemo(() => new Set(filtrados.filter((d) => noEscopo(d, incluir)).map((d) => d.dominio)), [filtrados, incluir]);
  const temFiltro = Object.keys(filtros).length > 0 || Boolean(busca.trim());

  const alternarFiltro = useCallback(
    (chave, valor) =>
      setFiltros((f) => {
        const n = { ...f };
        if (n[chave] === valor) delete n[chave];
        else n[chave] = valor;
        return n;
      }),
    [],
  );
  const definirFiltros = useCallback(
    (obj) =>
      setFiltros((f) => {
        const iguais = Object.entries(obj).every(([k, v]) => f[k] === v);
        const n = { ...f };
        for (const [k, v] of Object.entries(obj)) {
          if (iguais) delete n[k];
          else n[k] = v;
        }
        return n;
      }),
    [],
  );
  const removerFiltro = useCallback((chave) => setFiltros((f) => Object.fromEntries(Object.entries(f).filter(([k]) => k !== chave))), []);
  const fecharPainel = useCallback(() => setAberto(null), []);
  const carregarArquivo = useCallback((r) => {
    setEstado({ carregando: false, ...r });
    setFiltros({});
    setBusca('');
    setAberto(null);
  }, []);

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
          <p className="alerta-titulo">Não foi possível carregar os resultados.</p>
          <p>
            Coloque <code>resultados.json</code> (ou <code>resultados.exemplo.json</code>) em <code>public/</code>. Detalhe: {estado.erro}
          </p>
          <AbrirArquivo aoCarregar={carregarArquivo} />
        </div>
      </main>
    );
  }

  const props = { filtros, aoFiltrar: alternarFiltro, definirFiltros };
  const dominioAberto = aberto ? dominios.find((d) => d.dominio === aberto) ?? null : null;

  return (
    <>
      <div className="topo-fixo">
        {estado.exemplo && (
          <div className="faixa-exemplo" role="status">
            <strong>DADOS DE EXEMPLO — rode o scanner para ver os resultados reais</strong>
            <span>
              Exibindo <code>resultados.exemplo.json</code>, com TLS fictício. Gere <code>public/{ARQUIVO_REAL}</code> com{' '}
              <code>../04_montar_resultados.py</code>.
            </span>
          </div>
        )}
        <BarraFiltros
          filtros={filtros}
          busca={busca.trim()}
          nFiltrados={filtrados.length}
          total={baseTabela.length}
          aoRemover={removerFiltro}
          aoLimparBusca={() => setBusca('')}
          aoLimpar={() => {
            setFiltros({});
            setBusca('');
          }}
        />
      </div>

      <main className="pagina">
        <Cabecalho {...estado} aoCarregar={carregarArquivo} />
        <AlertaInterceptacao dados={estado.dados} dominios={escopo} />

        <nav className="sumario" aria-label="Seções">
          <a href="#pq"><span>01</span> Proteção pós-quântica</a>
          <a href="#cripto"><span>02</span> Criptografia e hash</a>
          <a href="#higiene"><span>03</span> Higiene passiva</a>
          <a href="#manutencao"><span>04</span> Manutenção e exposição</a>
          <a href="#hospedagem"><span>05</span> Hospedagem</a>
          <a href="#onde"><span>06</span> Mapa e domínios</a>
          <a href="#notas"><span>—</span> Notas</a>
        </nav>

        {dominios.length === 0 ? (
          <p className="vazio">O arquivo não contém domínios.</p>
        ) : (
          <>
            <Escopo
              todos={dominios}
              escopo={escopo}
              temValidacao={temValidacao}
              incluir={incluir}
              aoIncluir={setIncluirNC}
              aoVerDescartados={() => {
                setFiltros((f) => ({ ...f, validacao: 'descartado' }));
                document.getElementById('onde')?.scrollIntoView();
              }}
            />
            <Indicadores dominios={escopo} todos={dominios} incluir={incluir} />
            <SecaoPQ dominios={escopo} {...props} />
            <SecaoCripto dominios={escopo} {...props} />
            <SecaoHigiene dominios={escopo} {...props} />
            <SecaoManutencao dominios={escopo} {...props} />
            <SecaoHospedagem dominios={escopo} {...props} />
            <Secao
              num={6}
              id="onde"
              titulo="Onde estão e quem são"
              intro={
                <p>
                  Cada ponto colorido é um domínio testado, na cor da sua situação PQ; os pontos miúdos ao fundo são todos os
                  estabelecimentos ativos do município. Clicar numa barra de qualquer figura acima filtra o mapa e a tabela. Passe o
                  cursor numa linha para achar o ponto, ou num ponto para achar a linha; clique para abrir o detalhe.
                </p>
              }
            >
              <div className="onde">
                <Mapa
                  dominios={escopo}
                  visiveis={visiveis}
                  empresas={empresas}
                  destacado={destacado}
                  aoDestacar={setDestacado}
                  aoAbrir={setAberto}
                  temFiltro={temFiltro}
                />
                <Tabela
                  dominios={filtrados}
                  total={baseTabela.length}
                  busca={busca}
                  aoBuscar={setBusca}
                  filtros={filtros}
                  aoFiltrar={alternarFiltro}
                  destacado={destacado}
                  aoDestacar={setDestacado}
                  aoAbrir={setAberto}
                  aberto={aberto}
                />
              </div>
            </Secao>
          </>
        )}
        <Notas dados={estado.dados} />
      </main>
      <Painel dominio={dominioAberto} aoFechar={fecharPainel} />
      <DicaFlutuante />
    </>
  );
}

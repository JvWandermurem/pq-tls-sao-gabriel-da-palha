// Carregamento, normalização e agregação dos resultados do levantamento.

export const ARQUIVO_REAL = 'resultados.json';
export const ARQUIVO_EXEMPLO = 'resultados.exemplo.json';
export const MAPA_REAL = 'empresas_mapa.json';
export const MAPA_EXEMPLO = 'empresas_mapa.exemplo.json';

async function buscarJson(nome) {
  const url = `${import.meta.env.BASE_URL}${nome}`;
  const resp = await fetch(url, { cache: 'no-store' });
  if (!resp.ok) throw new Error(`${nome}: HTTP ${resp.status}`);
  // O servidor de desenvolvimento do Vite devolve index.html (200) para arquivos
  // inexistentes; por isso o texto é validado como JSON em vez de confiar no status.
  const texto = await resp.text();
  try {
    return JSON.parse(texto);
  } catch {
    throw new Error(`${nome}: não é JSON válido`);
  }
}

export function validar(dados, nome = 'arquivo') {
  if (!dados || typeof dados !== 'object' || !Array.isArray(dados.dominios)) {
    throw new Error(`${nome}: campo "dominios" ausente ou não é uma lista`);
  }
}

export function validarMapa(dados) {
  return dados && typeof dados === 'object' && Array.isArray(dados.pontos);
}

export async function carregarResultados() {
  try {
    const dados = await buscarJson(ARQUIVO_REAL);
    validar(dados, ARQUIVO_REAL);
    return { dados, fonte: ARQUIVO_REAL, exemplo: false };
  } catch (erroReal) {
    const dados = await buscarJson(ARQUIVO_EXEMPLO);
    validar(dados, ARQUIVO_EXEMPLO);
    return { dados, fonte: ARQUIVO_EXEMPLO, exemplo: true, motivo: erroReal.message };
  }
}

// Camada de contexto do mapa. O arquivo de exemplo só é usado junto com os resultados
// de exemplo, para nunca misturar pontos fictícios com medições reais.
export async function carregarEmpresas(exemplo) {
  const tentar = async (nome) => {
    const d = await buscarJson(nome);
    if (!validarMapa(d)) throw new Error(`${nome}: sem "pontos"`);
    return { ...d, _fonte: nome };
  };
  try {
    return await tentar(MAPA_REAL);
  } catch {
    if (!exemplo) return null;
    try {
      return await tentar(MAPA_EXEMPLO);
    } catch {
      return null;
    }
  }
}

// ---------- rótulos ----------

export const SETORES = {
  publico: 'Público',
  privado: 'Privado',
  terceiro_setor: 'Terceiro setor',
  desconhecido: 'Desconhecido',
  outro: 'Outro',
};

export const STATUS = {
  ok: 'HTTPS válido',
  sem_https: 'Sem HTTPS',
  falha: 'Falha no TLS',
  interceptado: 'Interceptado',
  sem_dns: 'Sem DNS',
};

export const CLASSES_PQ = {
  pq: { rotulo: 'Suporta PQ', curto: 'PQ', cor: 'var(--pq)' },
  classico: { rotulo: 'Só clássico', curto: 'Clássico', cor: 'var(--classico)' },
  indeterminado: { rotulo: 'Indeterminado', curto: 'Indet.', cor: 'var(--indeterminado)' },
  sem_tls: { rotulo: 'Sem HTTPS válido', curto: 'Sem TLS', cor: 'var(--sem-tls)' },
};
export const ORDEM_CLASSES = ['pq', 'classico', 'indeterminado', 'sem_tls'];

// ---------- validação de titularidade ----------
export const VALIDACAO = {
  confirmado: { rotulo: 'Confirmado', curto: 'confirmado' },
  provavel: { rotulo: 'Provável', curto: 'provável' },
  nao_confirmado: { rotulo: 'Não confirmado', curto: 'não confirmado' },
  descartado: { rotulo: 'Descartado', curto: 'descartado' },
  sem_validacao: { rotulo: 'Sem validação', curto: 'sem validação' },
};
export const ORDEM_VALIDACAO = ['confirmado', 'provavel', 'nao_confirmado', 'descartado', 'sem_validacao'];
export const EVIDENCIAS = {
  rdap_titular_cnpj: 'RDAP: titular com o mesmo CNPJ',
  pagina_cita_cnpj: 'Página cita o CNPJ',
  pagina_cita_municipio: 'Página cita o município',
  pagina_cita_nome: 'Página cita o nome',
  link_portal_oficial: 'Link no portal oficial',
  dominio_oficial_gov: 'Domínio oficial (.gov.br/.leg.br)',
  email_cnpj: 'E-mail do cadastro CNPJ',
  dominio_compartilhado: 'Domínio compartilhado por outras entidades',
  fornecedor_compartilhado: 'Sistema de fornecedor compartilhado',
};

// Escopo das estatísticas: só confirmado + provável por padrão; "não confirmado" (e arquivos sem
// validação) só com o controle ligado; "descartado" nunca.
export function noEscopo(d, incluirNaoConfirmados) {
  if (d._validacao === 'confirmado' || d._validacao === 'provavel') return true;
  if (d._validacao === 'descartado') return false;
  return incluirNaoConfirmados;
}

// ---------- e-mail (SMTP/STARTTLS) ----------
// Erro de rede local (porta 25 bloqueada na medição) não diz nada sobre o servidor: indeterminado.
export const ehBloqueioPorta25 = (erro) => Boolean(erro) && /porta 25|port 25|bloquead|blocked|filtrad|filtered|timed? ?out|timeout|tempo esgotado|unreachable|inalcan/i.test(erro);

export function classeMx(m) {
  if (!m) return 'indeterminado';
  if (m.erro && ehBloqueioPorta25(m.erro)) return 'indeterminado';
  if (m.starttls === false) return 'sem_starttls';
  if (m.starttls !== true) return 'indeterminado';
  if (m.pq_suporta === true) return 'pq';
  if (m.pq_suporta === false) return 'classico';
  return 'indeterminado';
}
export const CLASSES_EMAIL = {
  pq: { rotulo: 'PQ em todos os MX', cor: 'var(--pq)' },
  parcial: { rotulo: 'PQ em parte dos MX', cor: 'var(--pq)', textura: true },
  classico: { rotulo: 'Só clássico', cor: 'var(--classico)' },
  sem_starttls: { rotulo: 'STARTTLS ausente', cor: 'var(--critico)' },
  indeterminado: { rotulo: 'Indeterminado', cor: 'var(--indeterminado)' },
};
export const ORDEM_EMAIL = ['pq', 'parcial', 'classico', 'sem_starttls', 'indeterminado'];

export function classeEmailDominio(lista) {
  if (!Array.isArray(lista) || !lista.length) return null;
  const cls = lista.map(classeMx);
  const det = cls.filter((c) => c !== 'indeterminado');
  if (!det.length) return 'indeterminado';
  if (det.includes('sem_starttls')) return 'sem_starttls';
  const pq = det.filter((c) => c === 'pq').length;
  if (pq === det.length) return 'pq';
  if (pq > 0) return 'parcial';
  return 'classico';
}

export const PRECISAO = {
  endereco: 'endereço exato',
  rua: 'nível de rua',
  bairro: 'nível de bairro',
  municipio: 'só o município',
};

export const ehGrupoPQ = (g) => typeof g === 'string' && /mlkem|kyber/i.test(g);

const VERSOES_LEGADAS = new Set(['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.0', 'TLSv1.1']);
export const ehVersaoLegada = (v) => VERSOES_LEGADAS.has(v);

// Software exposto em versão sem suporte (destacado em vermelho).
export function ehSoftwareAntigo(v) {
  if (!v) return false;
  const s = String(v);
  const php = s.match(/PHP\/(\d+)\.(\d+)/i);
  if (php) {
    const [maj, min] = [Number(php[1]), Number(php[2])];
    return maj < 8 || (maj === 8 && min < 1); // PHP < 8.1 sem suporte de segurança
  }
  const apache = s.match(/Apache\/(\d+)\.(\d+)/i);
  if (apache) return Number(apache[1]) < 2 || (Number(apache[1]) === 2 && Number(apache[2]) < 4);
  const nginx = s.match(/nginx\/(\d+)\.(\d+)/i);
  if (nginx) return Number(nginx[1]) === 1 && Number(nginx[2]) < 20;
  const iis = s.match(/IIS\/(\d+)/i);
  if (iis) return Number(iis[1]) < 10;
  return false;
}

export function ehFraco(dimensao, valor) {
  if (valor == null) return false;
  const v = String(valor);
  switch (dimensao) {
    case 'versao':
    case 'aceita':
      return ehVersaoLegada(v);
    case 'hash':
      return /^(SHA1|MD5)$/i.test(v);
    case 'simetrica':
      return /CBC|3DES|DES|RC4|NULL/i.test(v);
    case 'cifra':
    case 'cifra12':
      return /CBC|3DES|RC4|NULL|EXPORT|-SHA$|^DES/i.test(v) || /^(?!ECDHE|DHE|TLS_)/.test(v);
    case 'chave':
      return /RSA (512|768|1024)\b/.test(v);
    case 'assinatura':
    case 'sighs':
      return /sha1|md5/i.test(v);
    case 'verificacao':
      return v !== 'Válido';
    case 'validade':
      return v === 'Expirado';
    case 'dmarc':
      return v === 'Sem DMARC' || v === 'none';
    case 'spf':
      return v === 'Sem SPF' || v === '~all' || v === '?all' || v === '+all';
    case 'emailpq':
      return v === 'sem_starttls';
    case 'server':
    case 'powered':
      return ehSoftwareAntigo(v);
    default:
      return false;
  }
}

// OpenSSL escreve o mesmo grupo de formas diferentes (TLS 1.3 vs. "Server Temp Key" do TLS 1.2).
const SINONIMOS_GRUPO = {
  x25519: 'X25519',
  x448: 'X448',
  prime256v1: 'secp256r1',
  'p-256': 'secp256r1',
  p256: 'secp256r1',
  'p-384': 'secp384r1',
  p384: 'secp384r1',
  'p-521': 'secp521r1',
  p521: 'secp521r1',
};
export const normalizarGrupo = (g) => (typeof g === 'string' && g ? SINONIMOS_GRUPO[g.toLowerCase()] ?? g : g ?? null);

export function faixaValidade(dias) {
  if (dias == null) return null;
  if (dias < 0) return 'Expirado';
  if (dias <= 30) return 'Até 30 dias';
  if (dias <= 90) return '31 a 90 dias';
  if (dias <= 200) return '91 a 200 dias';
  return 'Mais de 200 dias';
}
export const ORDEM_VALIDADE = ['Expirado', 'Até 30 dias', '31 a 90 dias', '91 a 200 dias', 'Mais de 200 dias'];

// ---------- geografia ----------

// Hash determinístico (FNV-1a) para espalhar marcadores imprecisos sem aleatoriedade.
export function hash32(texto) {
  let h = 0x811c9dc5;
  for (let i = 0; i < texto.length; i++) {
    h ^= texto.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

const RAIO_JITTER_M = { endereco: 0, rua: 45, bairro: 220, municipio: 650 };

export function espalhar(lat, lon, precisao, chave) {
  const raio = RAIO_JITTER_M[precisao] ?? RAIO_JITTER_M.municipio;
  if (!raio) return [lat, lon];
  const h = hash32(String(chave));
  const angulo = ((h & 0xffff) / 0xffff) * 2 * Math.PI;
  const r = raio * Math.sqrt(((h >>> 16) & 0xffff) / 0xffff);
  const dLat = (r * Math.sin(angulo)) / 111320;
  const dLon = (r * Math.cos(angulo)) / (111320 * Math.cos((lat * Math.PI) / 180));
  return [lat + dLat, lon + dLon];
}

// ---------- normalização ----------

export function normalizar(d) {
  const tls = d.tls ?? {};
  const pq = tls.pq ?? {};
  const status = tls.status ?? 'falha';
  const okTls = status === 'ok';
  let classePQ;
  if (!okTls) classePQ = 'sem_tls';
  else if (pq.suporta === true) classePQ = 'pq';
  else if (pq.suporta === false) classePQ = 'classico';
  else classePQ = 'indeterminado';
  const grupo = normalizarGrupo(pq.grupo_negociado);
  const loc = d.localizacao;
  const validacao = d.validacao?.status && VALIDACAO[d.validacao.status] ? d.validacao.status : 'sem_validacao';
  const temLoc = loc && Number.isFinite(loc.lat) && Number.isFinite(loc.lon);
  return {
    ...d,
    _status: status,
    _okTls: okTls,
    _classePQ: classePQ,
    _suporta: okTls ? pq.suporta ?? null : null,
    _grupo: grupo,
    _negociaPQ: okTls && grupo ? ehGrupoPQ(grupo) : null,
    _versoes: tls.versoes_aceitas ?? [],
    _legado: (tls.versoes_aceitas ?? []).some(ehVersaoLegada),
    _setor: d.setor ?? 'desconhecido',
    _nomeExibicao: d.nome_fantasia ? `${d.entidade ?? '—'} (${d.nome_fantasia})` : d.entidade ?? null,
    _org: d.hospedagem?.org ?? null,
    _asn: d.hospedagem?.asn ?? null,
    _dias: tls.certificado?.dias_restantes ?? null,
    _validacao: validacao,
    _emailClasse: classeEmailDominio(d.passivo?.email_tls),
    _pos: temLoc ? espalhar(loc.lat, loc.lon, loc.precisao, d.cnpj || d.dominio) : null,
  };
}

// ---------- agregação ----------

export const pct = (n, total) => (total > 0 ? (100 * n) / total : 0);
export const fmtPct = (n, total) => (total > 0 ? `${Math.round(pct(n, total)).toLocaleString('pt-BR')}%` : '—');
export const fmtN = (n) => Number(n).toLocaleString('pt-BR');

export function contar(lista, fn) {
  const mapa = new Map();
  for (const item of lista) {
    let vals = fn(item);
    if (!Array.isArray(vals)) vals = [vals];
    for (const v of new Set(vals)) {
      if (v == null || v === '') continue;
      mapa.set(v, (mapa.get(v) ?? 0) + 1);
    }
  }
  return [...mapa.entries()]
    .map(([rotulo, valor]) => ({ rotulo, valor }))
    .sort((a, b) => b.valor - a.valor || String(a.rotulo).localeCompare(String(b.rotulo), 'pt-BR'));
}

export function distribuicaoPQ(lista) {
  const c = { pq: 0, classico: 0, indeterminado: 0, sem_tls: 0 };
  for (const d of lista) c[d._classePQ] += 1;
  return c;
}

export function agruparPor(lista, fn) {
  const mapa = new Map();
  for (const d of lista) {
    const k = fn(d);
    if (!mapa.has(k)) mapa.set(k, []);
    mapa.get(k).push(d);
  }
  return mapa;
}

export const fmtData = (iso) => {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('pt-BR', { dateStyle: 'long', timeStyle: 'short' });
};

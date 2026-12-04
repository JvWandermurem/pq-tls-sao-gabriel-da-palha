// Carregamento, normalização e agregação dos resultados do levantamento.

export const ARQUIVO_REAL = 'resultados.json';
export const ARQUIVO_EXEMPLO = 'resultados.exemplo.json';

async function buscarJson(nome) {
  const url = `${import.meta.env.BASE_URL}${nome}`;
  const resp = await fetch(url, { cache: 'no-store' });
  if (!resp.ok) throw new Error(`${nome}: HTTP ${resp.status}`);
  // O servidor de desenvolvimento do Vite devolve index.html (200) para arquivos
  // inexistentes; por isso o texto é validado como JSON em vez de confiar no status.
  const texto = await resp.text();
  let dados;
  try {
    dados = JSON.parse(texto);
  } catch {
    throw new Error(`${nome}: não é JSON válido`);
  }
  validar(dados, nome);
  return dados;
}

export function validar(dados, nome = 'arquivo') {
  if (!dados || typeof dados !== 'object' || !Array.isArray(dados.dominios)) {
    throw new Error(`${nome}: campo "dominios" ausente ou não é uma lista`);
  }
}

export async function carregarResultados() {
  try {
    return { dados: await buscarJson(ARQUIVO_REAL), fonte: ARQUIVO_REAL, exemplo: false };
  } catch (erroReal) {
    const dados = await buscarJson(ARQUIVO_EXEMPLO);
    return { dados, fonte: ARQUIVO_EXEMPLO, exemplo: true, motivo: erroReal.message };
  }
}

// ---------- rótulos ----------

export const SETORES = {
  publico: 'Público',
  privado: 'Privado',
  terceiro_setor: 'Terceiro setor',
  desconhecido: 'Desconhecido',
};

export const STATUS = {
  ok: 'HTTPS ok',
  sem_https: 'Sem HTTPS',
  falha: 'Falha no TLS',
  interceptado: 'Interceptado',
  sem_dns: 'Sem DNS',
};

// Classe PQ de um domínio (usada para cor e para as barras empilhadas).
export const CLASSES_PQ = {
  pq: { rotulo: 'Suporta PQ', cor: 'var(--pq)' },
  classico: { rotulo: 'Só clássico', cor: 'var(--classico)' },
  indeterminado: { rotulo: 'Indeterminado', cor: 'var(--indeterminado)' },
  sem_tls: { rotulo: 'Sem TLS válido', cor: 'var(--sem-tls)' },
};
export const ORDEM_CLASSES = ['pq', 'classico', 'indeterminado', 'sem_tls'];

export const ehGrupoPQ = (g) => typeof g === 'string' && /mlkem|kyber/i.test(g);

const VERSOES_LEGADAS = new Set(['SSLv2', 'SSLv3', 'TLSv1', 'TLSv1.0', 'TLSv1.1']);
export const ehVersaoLegada = (v) => VERSOES_LEGADAS.has(v);

// Itens considerados fracos/obsoletos em cada dimensão (destacados em vermelho).
export function ehFraco(dimensao, valor) {
  if (valor == null) return false;
  const v = String(valor);
  switch (dimensao) {
    case 'versao':
      return ehVersaoLegada(v);
    case 'hash':
    case 'hash_assinatura':
      return /^(SHA1|MD5)$/i.test(v);
    case 'cifra_simetrica':
      return /CBC|3DES|DES|RC4|NULL/i.test(v);
    case 'cifra':
    case 'cifra_tls12':
      return /CBC|3DES|RC4|NULL|EXPORT|-SHA$|^AES\d+-SHA|^DES/i.test(v) || /^(?!ECDHE|DHE|TLS_)/.test(v);
    case 'chave':
      return /RSA (512|768|1024)\b/.test(v);
    case 'assinatura':
      return /sha1|md5/i.test(v);
    case 'assinatura_handshake':
      return /sha1|md5/i.test(v);
    default:
      return false;
  }
}

// ---------- normalização ----------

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
  return {
    ...d,
    _status: status,
    _okTls: okTls,
    _classePQ: classePQ,
    _suporta: okTls ? (pq.suporta ?? null) : null,
    _grupo: grupo,
    _negociaPQ: okTls && grupo ? ehGrupoPQ(grupo) : null,
    _versoes: tls.versoes_aceitas ?? [],
    _legado: (tls.versoes_aceitas ?? []).some(ehVersaoLegada),
    _setor: d.setor ?? 'desconhecido',
    _nomeExibicao: d.nome_fantasia ? `${d.entidade ?? '—'} (${d.nome_fantasia})` : d.entidade ?? null,
    _org: d.hospedagem?.org ?? null,
    _asn: d.hospedagem?.asn ?? null,
    _dias: tls.certificado?.dias_restantes ?? null,
  };
}

// ---------- agregação ----------

export const pct = (n, total) => (total > 0 ? (100 * n) / total : 0);
export const fmtPct = (n, total) => (total > 0 ? `${pct(n, total).toLocaleString('pt-BR', { maximumFractionDigits: 0 })}%` : '—');

// Conta valores de um campo (função) e devolve [{rotulo, valor}] ordenado.
export function contar(lista, fn, { incluirNulos = false, rotuloNulo = 'Não informado' } = {}) {
  const mapa = new Map();
  for (const item of lista) {
    let vals = fn(item);
    if (!Array.isArray(vals)) vals = [vals];
    for (const v of vals) {
      if (v == null || v === '') {
        if (!incluirNulos) continue;
        mapa.set(rotuloNulo, (mapa.get(rotuloNulo) ?? 0) + 1);
      } else {
        mapa.set(v, (mapa.get(v) ?? 0) + 1);
      }
    }
  }
  return [...mapa.entries()]
    .map(([rotulo, valor]) => ({ rotulo, valor }))
    .sort((a, b) => b.valor - a.valor || String(a.rotulo).localeCompare(String(b.rotulo), 'pt-BR'));
}

// Distribuição das classes PQ para um subconjunto.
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

export function faixaValidade(dias) {
  if (dias == null) return null;
  if (dias < 0) return 'Expirado';
  if (dias <= 30) return 'Até 30 dias';
  if (dias <= 90) return '31 a 90 dias';
  if (dias <= 200) return '91 a 200 dias';
  return 'Mais de 200 dias';
}
export const ORDEM_VALIDADE = ['Expirado', 'Até 30 dias', '31 a 90 dias', '91 a 200 dias', 'Mais de 200 dias'];

export const fmtData = (iso) => {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString('pt-BR', { dateStyle: 'long', timeStyle: 'short' });
};

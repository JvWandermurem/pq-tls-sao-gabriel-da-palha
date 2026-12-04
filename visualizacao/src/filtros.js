// Facetas do filtro cruzado. Cada faceta extrai de um domínio normalizado o(s) valor(es)
// usados tanto para contar nos gráficos quanto para filtrar tabela e mapa — a mesma função
// nos dois lados garante que clicar numa barra de "n domínios" deixe exatamente n linhas.
import { SETORES, STATUS, CLASSES_PQ, VALIDACAO, CLASSES_EMAIL, faixaValidade } from './dados.js';

const tls = (d) => (d._okTls ? d.tls ?? {} : {});
const cert = (d) => (d._okTls ? d.tls?.certificado ?? null : null);
const dnsP = (d) => d.passivo?.dns ?? null;
const httpP = (d) => d.passivo?.http ?? null;
const enr = (d) => d.enriquecimento ?? {};

export function faixaExpiracao(dias) {
  if (dias == null) return null;
  if (dias < 0) return 'Vencido';
  if (dias < 30) return 'Menos de 30 dias';
  if (dias < 60) return '30 a 59 dias';
  if (dias < 180) return '60 a 179 dias';
  return '180 dias ou mais';
}
export const ORDEM_EXPIRACAO = ['Vencido', 'Menos de 30 dias', '30 a 59 dias', '60 a 179 dias', '180 dias ou mais'];

export function faixaIdade(dataIso) {
  if (!dataIso) return null;
  const ano = Number(String(dataIso).slice(0, 4));
  if (!Number.isFinite(ano)) return null;
  if (ano < 2005) return 'antes de 2005';
  if (ano < 2010) return '2005–2009';
  if (ano < 2015) return '2010–2014';
  if (ano < 2020) return '2015–2019';
  return '2020 em diante';
}
export const ORDEM_IDADE = ['antes de 2005', '2005–2009', '2010–2014', '2015–2019', '2020 em diante'];

export const FACETAS = {
  setor: { rotulo: 'Setor', fn: (d) => d._setor, fmt: (v) => SETORES[v] ?? v },
  validacao: { rotulo: 'Validação', fn: (d) => d._validacao, fmt: (v) => VALIDACAO[v]?.rotulo ?? v },
  emailpq: { rotulo: 'E-mail (STARTTLS)', fn: (d) => d._emailClasse, fmt: (v) => CLASSES_EMAIL[v]?.rotulo ?? v },
  mxgrupo: { rotulo: 'Grupo no MX', fn: (d) => (d.passivo?.email_tls ?? []).filter((m) => m.starttls === true && !m.erro).map((m) => m.grupo_negociado).filter(Boolean), mono: true },
  cms: { rotulo: 'CMS', fn: (d) => (enr(d).pagina ? enr(d).pagina.cms ?? 'Não identificado' : null) },
  libvelha: { rotulo: 'Biblioteca desatualizada', fn: (d) => (enr(d).pagina?.bibliotecas ?? []).filter((b) => b.desatualizada).map((b) => `${b.nome} ${b.versao ?? ''}`.trim()), mono: true },
  rastreador: { rotulo: 'Rastreador', fn: (d) => enr(d).pagina?.rastreadores ?? [] },
  ca: { rotulo: 'CA no CT', fn: (d) => Object.keys(enr(d).ct?.emissores ?? {}) },
  titular: { rotulo: 'Titular (RDAP)', fn: (d) => enr(d).rdap?.titular ?? null, fmt: (v) => ({ pessoa_juridica: 'Pessoa jurídica', pessoa_fisica: 'Pessoa física', desconhecido: 'Desconhecido' })[v] ?? v },
  idade: { rotulo: 'Primeiro registro (Wayback)', fn: (d) => faixaIdade(enr(d).wayback?.primeiro_registro) },
  classe: { rotulo: 'Situação PQ', fn: (d) => d._classePQ, fmt: (v) => CLASSES_PQ[v]?.rotulo ?? v },
  status: { rotulo: 'Status', fn: (d) => d._status, fmt: (v) => STATUS[v] ?? v },
  grupo: { rotulo: 'Grupo negociado', fn: (d) => (d._okTls ? d._grupo : null), mono: true },
  aceitoPQ: { rotulo: 'Aceita grupo PQ', fn: (d) => (d._suporta === true ? d.tls?.pq?.grupos_pq_aceitos ?? [] : []), mono: true },
  versao: { rotulo: 'Versão TLS', fn: (d) => tls(d).versao ?? null, mono: true },
  aceita: { rotulo: 'Aceita versão', fn: (d) => (d._okTls ? d._versoes : []), mono: true },
  cifra: { rotulo: 'Suíte', fn: (d) => tls(d).cifra ?? null, mono: true },
  simetrica: { rotulo: 'Cifra simétrica', fn: (d) => tls(d).cifra_simetrica ?? null, mono: true },
  hash: { rotulo: 'Hash', fn: (d) => tls(d).hash ?? null, mono: true },
  cifra12: { rotulo: 'Suíte TLS 1.2', fn: (d) => tls(d).cifra_tls12 ?? null, mono: true },
  sighs: { rotulo: 'Assinatura do handshake', fn: (d) => tls(d).assinatura_handshake ?? null, mono: true },
  chave: { rotulo: 'Chave do certificado', fn: (d) => cert(d)?.chave ?? null, mono: true },
  assinatura: { rotulo: 'Assinatura do certificado', fn: (d) => cert(d)?.assinatura ?? null, mono: true },
  emissor: { rotulo: 'Emissor', fn: (d) => cert(d)?.emissor ?? null },
  verificacao: {
    rotulo: 'Verificação',
    fn: (d) => {
      const c = cert(d);
      if (!c) return null;
      return c.verificacao === 'ok' ? 'Válido' : c.verificacao ?? null;
    },
  },
  validade: { rotulo: 'Validade', fn: (d) => (cert(d) ? faixaValidade(d._dias) : null) },
  org: { rotulo: 'Hospedagem', fn: (d) => (d.dns?.ok ? d._org ?? 'Não identificado' : null) },
  pais: { rotulo: 'País do IP', fn: (d) => (d.dns?.ok ? d.hospedagem?.pais ?? 'Não identificado' : null), mono: true },
  email: { rotulo: 'Provedor de e-mail', fn: (d) => (dnsP(d) ? dnsP(d).provedor_email ?? 'Sem MX' : null) },
  dnsprov: { rotulo: 'Provedor de DNS', fn: (d) => (dnsP(d) ? dnsP(d).provedor_dns ?? 'Não identificado' : null) },
  spf: {
    rotulo: 'SPF',
    fn: (d) => {
      const n = dnsP(d);
      if (!n || !(n.mx ?? []).length) return null;
      if (!n.spf) return 'Sem SPF';
      return n.spf_qualificador ?? (n.spf.match(/([-~?+])all/)?.[1] ? `${n.spf.match(/([-~?+])all/)[1]}all` : 'SPF sem "all"');
    },
    mono: true,
  },
  dmarc: {
    rotulo: 'DMARC',
    fn: (d) => (dnsP(d) && (dnsP(d).mx ?? []).length ? dnsP(d).dmarc_politica ?? (dnsP(d).dmarc ? 'sem política' : 'Sem DMARC') : null),
    mono: true,
  },
  server: { rotulo: 'Servidor', fn: (d) => (httpP(d) ? httpP(d).server ?? 'Não informado' : null), mono: true },
  powered: { rotulo: 'X-Powered-By', fn: (d) => (httpP(d) ? httpP(d).x_powered_by ?? 'Não informado' : null), mono: true },
  precisao: { rotulo: 'Precisão da localização', fn: (d) => d.localizacao?.precisao ?? null },
};

export function correspondeFaceta(d, chave, valor) {
  const f = FACETAS[chave];
  if (!f) return true;
  const v = f.fn(d);
  return Array.isArray(v) ? v.includes(valor) : v === valor;
}

export function aplicarFiltros(dominios, filtros, busca = '') {
  const q = busca.trim().toLowerCase();
  const entradas = Object.entries(filtros);
  return dominios.filter((d) => {
    for (const [k, v] of entradas) if (!correspondeFaceta(d, k, v)) return false;
    if (!q) return true;
    return [d.dominio, d.host_testado, d.entidade, d.nome_fantasia, d.cnpj, d.categoria, d._org, d._asn, d._grupo, d.localizacao?.bairro]
      .filter(Boolean)
      .some((x) => String(x).toLowerCase().includes(q));
  });
}

export const rotuloValor = (chave, valor) => FACETAS[chave]?.fmt?.(valor) ?? String(valor);

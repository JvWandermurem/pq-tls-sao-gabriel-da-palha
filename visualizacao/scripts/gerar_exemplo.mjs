// Gera os arquivos de EXEMPLO da visualização, com dados FICTÍCIOS:
//   public/resultados.exemplo.json    (formato de resultados.json, produzido por ../03_scan_pqtls.py)
//   public/empresas_mapa.exemplo.json (formato de empresas_mapa.json: pontos anônimos de estabelecimentos)
// Uso (na pasta visualizacao/):  node scripts/gerar_exemplo.mjs
// Só os 5 domínios públicos confirmados são reais; todos os resultados de TLS, e-mail, HTTP e
// localizações são inventados. Coordenadas ficam a até ~1,5 km do centro da cidade.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const PUBLIC = join(dirname(fileURLToPath(import.meta.url)), '..', 'public');
const out = process.argv[2] ?? join(PUBLIC, 'resultados.exemplo.json');
const outMapa = process.argv[3] ?? join(PUBLIC, 'empresas_mapa.exemplo.json');
const CENTRO = { lat: -19.0186, lon: -40.5365 };
const HOJE = new Date('2026-12-04T15:00:00Z');
let seed = 42;
const rnd = () => ((seed = (seed * 1103515245 + 12345) % 2147483648) / 2147483648);
const pick = (a) => a[Math.floor(rnd() * a.length)];
// CNPJ obviamente fictício (raiz 99.999.9xx) para não coincidir com empresa real.
let nCnpj = 0;
const cnpj = () => `999999${String(++nCnpj).padStart(2, '0')}000100`;
// IPs só de faixas de documentação (RFC 5737): nunca apontam para hosts reais.
const ip = (p) => `${p}.${Math.floor(rnd() * 250) + 1}`;
const dataMais = (dias) => {
  const d = new Date(HOJE.getTime() + dias * 86400000);
  return d.toISOString().slice(0, 10);
};

const HOST = {
  cf: { asn: 'AS13335', org: 'Cloudflare, Inc.', pais: 'US', ip: '192.0.2' },
  locaweb: { asn: 'AS27715', org: 'Locaweb Serviços de Internet S/A', pais: 'BR', ip: '198.51.100' },
  hostgator: { asn: 'AS46606', org: 'Unified Layer (HostGator)', pais: 'US', ip: '203.0.113' },
  hostinger: { asn: 'AS47583', org: 'Hostinger International Limited', pais: 'LT', ip: '192.0.2' },
  aws: { asn: 'AS16509', org: 'Amazon.com, Inc.', pais: 'BR', ip: '198.51.100' },
  google: { asn: 'AS15169', org: 'Google LLC', pais: 'US', ip: '203.0.113' },
  claro: { asn: 'AS28573', org: 'Claro NXT', pais: 'BR', ip: '192.0.2' },
  regional: { asn: 'AS64500', org: 'Provedor regional A (exemplo)', pais: 'BR', ip: '198.51.100' },
  kinghost: { asn: 'AS64501', org: 'Hospedagem nacional B (exemplo)', pais: 'BR', ip: '203.0.113' },
  azure: { asn: 'AS8075', org: 'Microsoft Corporation', pais: 'BR', ip: '192.0.2' },
  nulo: { asn: null, org: null, pais: null, ip: '192.0.2' },
};

const CERT = {
  le_rsa: { emissor: "Let's Encrypt R12", chave: 'RSA 2048', assinatura: 'sha256WithRSAEncryption', hash_assinatura: 'SHA256', dias: [12, 85] },
  le_ec: { emissor: "Let's Encrypt E7", chave: 'EC P-256', assinatura: 'ecdsa-with-SHA384', hash_assinatura: 'SHA384', dias: [10, 80] },
  gts: { emissor: 'Google Trust Services WE1', chave: 'EC P-256', assinatura: 'ecdsa-with-SHA256', hash_assinatura: 'SHA256', dias: [20, 85] },
  sectigo: { emissor: 'Sectigo RSA Domain Validation Secure Server CA', chave: 'RSA 2048', assinatura: 'sha256WithRSAEncryption', hash_assinatura: 'SHA256', dias: [60, 360] },
  digicert: { emissor: 'DigiCert Global G2 TLS RSA SHA256 2020 CA1', chave: 'RSA 2048', assinatura: 'sha256WithRSAEncryption', hash_assinatura: 'SHA256', dias: [90, 380] },
  globalsign4096: { emissor: 'GlobalSign RSA OV SSL CA 2018', chave: 'RSA 4096', assinatura: 'sha256WithRSAEncryption', hash_assinatura: 'SHA256', dias: [100, 390] },
  amazon: { emissor: 'Amazon RSA 2048 M03', chave: 'RSA 2048', assinatura: 'sha256WithRSAEncryption', hash_assinatura: 'SHA256', dias: [120, 390] },
  cpanel: { emissor: 'cPanel, Inc. Certification Authority', chave: 'RSA 2048', assinatura: 'sha256WithRSAEncryption', hash_assinatura: 'SHA256', dias: [5, 88] },
  le_p384: { emissor: "Let's Encrypt E8", chave: 'EC P-384', assinatura: 'ecdsa-with-SHA384', hash_assinatura: 'SHA384', dias: [30, 85] },
};

const SIG = { 'RSA 2048': 'rsa_pss_rsae_sha256', 'RSA 4096': 'rsa_pss_rsae_sha256', 'EC P-256': 'ecdsa_secp256r1_sha256', 'EC P-384': 'ecdsa_secp384r1_sha384' };

// perfis de TLS
function tls(perfil, certKey, opts = {}) {
  const c = CERT[certKey];
  const dias = opts.dias ?? Math.round(c.dias[0] + rnd() * (c.dias[1] - c.dias[0]));
  const certificado = {
    emissor: c.emissor, chave: c.chave, assinatura: c.assinatura, hash_assinatura: c.hash_assinatura,
    valido_ate: dataMais(dias), dias_restantes: dias,
    verificacao: opts.verificacao ?? (dias < 0 ? 'certificate has expired' : 'ok'),
  };
  const aes256 = { cifra: 'TLS_AES_256_GCM_SHA384', cifra_simetrica: 'AES-256-GCM', hash: 'SHA384' };
  const aes128 = { cifra: 'TLS_AES_128_GCM_SHA256', cifra_simetrica: 'AES-128-GCM', hash: 'SHA256' };
  const chacha = { cifra: 'TLS_CHACHA20_POLY1305_SHA256', cifra_simetrica: 'CHACHA20-POLY1305', hash: 'SHA256' };
  const cif13 = opts.cifra === 'aes128' ? aes128 : opts.cifra === 'chacha' ? chacha : aes256;
  const rsa = c.chave.startsWith('RSA');
  const cifra12 = rsa ? 'ECDHE-RSA-AES256-GCM-SHA384' : 'ECDHE-ECDSA-AES256-GCM-SHA384';
  const base = { status: 'ok', erro: null, certificado, assinatura_handshake: SIG[c.chave] };
  const versoes = opts.legado ? ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'] : ['TLSv1.2', 'TLSv1.3'];
  switch (perfil) {
    case 'pq_cf':
      return { ...base, pq: { suporta: true, grupo_negociado: 'X25519MLKEM768', grupos_pq_aceitos: ['X25519MLKEM768'] }, versao: 'TLSv1.3', versoes_aceitas: ['TLSv1.2', 'TLSv1.3'], ...cif13, cifra_tls12: cifra12 };
    case 'pq_ossl35':
      return { ...base, pq: { suporta: true, grupo_negociado: 'X25519MLKEM768', grupos_pq_aceitos: ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'] }, versao: 'TLSv1.3', versoes_aceitas: versoes, ...cif13, cifra_tls12: cifra12 };
    case 'pq_p256':
      return { ...base, pq: { suporta: true, grupo_negociado: 'SecP256r1MLKEM768', grupos_pq_aceitos: ['SecP256r1MLKEM768'] }, versao: 'TLSv1.3', versoes_aceitas: versoes, ...cif13, cifra_tls12: cifra12 };
    case 'pq_mlkem1024':
      return { ...base, pq: { suporta: true, grupo_negociado: 'MLKEM1024', grupos_pq_aceitos: ['MLKEM768', 'MLKEM1024', 'X25519MLKEM768'] }, versao: 'TLSv1.3', versoes_aceitas: ['TLSv1.3'], ...cif13, cifra_tls12: null };
    case 'pq_prefere_classico':
      return { ...base, pq: { suporta: true, grupo_negociado: 'X25519', grupos_pq_aceitos: ['X25519MLKEM768'] }, versao: 'TLSv1.3', versoes_aceitas: versoes, ...cif13, cifra_tls12: cifra12 };
    case 'classico13':
      return { ...base, pq: { suporta: false, grupo_negociado: opts.grupo ?? 'X25519', grupos_pq_aceitos: [] }, versao: 'TLSv1.3', versoes_aceitas: versoes, ...cif13, cifra_tls12: cifra12 };
    case 'classico12':
      return {
        ...base, pq: { suporta: false, grupo_negociado: opts.grupo ?? 'secp256r1', grupos_pq_aceitos: [] }, versao: 'TLSv1.2',
        versoes_aceitas: opts.legado ? ['TLSv1', 'TLSv1.1', 'TLSv1.2'] : ['TLSv1.2'],
        cifra: opts.cifra12 ?? cifra12, cifra_simetrica: opts.cifra12 && !opts.cifra12.includes('GCM') ? 'AES-256-CBC' : (opts.cifra12?.includes('AES128') ? 'AES-128-GCM' : 'AES-256-GCM'),
        hash: opts.cifra12?.endsWith('SHA') ? 'SHA1' : (opts.cifra12?.includes('SHA256') ? 'SHA256' : 'SHA384'),
        cifra_tls12: opts.cifra12 ?? cifra12, assinatura_handshake: rsa ? 'rsa_pkcs1_sha256' : 'ecdsa_secp256r1_sha256',
      };
    case 'desconhecido':
      return { ...base, pq: { suporta: null, grupo_negociado: 'X25519', grupos_pq_aceitos: [] }, versao: 'TLSv1.3', versoes_aceitas: versoes, ...cif13, cifra_tls12: cifra12 };
    default:
      throw new Error(perfil);
  }
}

const vazio = (status, erro) => ({
  status, erro, pq: { suporta: null, grupo_negociado: null, grupos_pq_aceitos: [] }, versao: null, versoes_aceitas: [],
  cifra: null, cifra_simetrica: null, hash: null, cifra_tls12: null, assinatura_handshake: null, certificado: null,
});

function interceptado() {
  return {
    ...tls('classico12', 'le_rsa', { grupo: 'secp384r1' }),
    status: 'interceptado',
    erro: 'Certificado emitido pela CA de inspeção TLS de um proxy (exemplo) — resposta do proxy, não do servidor real',
    certificado: { emissor: 'CA de inspeção TLS do proxy (exemplo)', chave: 'RSA 2048', assinatura: 'sha256WithRSAEncryption', hash_assinatura: 'SHA256', valido_ate: dataMais(300), dias_restantes: 300, verificacao: 'self-signed certificate in certificate chain' },
    pq: { suporta: null, grupo_negociado: 'secp384r1', grupos_pq_aceitos: [] },
  };
}

// [dominio, entidade (razão social), setor, categoria, cnae, fontes, hospedagem, tls, extra{cnpj, nome_fantasia}]
// Somente os 5 primeiros domínios são reais (confirmados); TODOS os dados de TLS são fictícios.
const L = [
  ['saogabriel.es.gov.br', 'Prefeitura Municipal de São Gabriel da Palha', 'publico', 'prefeitura', '8411600', ['portal_prefeitura', 'semente'], 'claro', ['classico12', 'le_rsa', { legado: true }], { cnpj: '27174127000100' }],
  ['camarasgp.es.gov.br', 'Câmara Municipal de São Gabriel da Palha', 'publico', 'camara', '8411600', ['portal_prefeitura', 'crtsh', 'semente'], 'cf', ['pq_cf', 'gts'], { cnpj: null }],
  ['es-saogabrieldapalha-pm-nfs.cloud.el.com.br', 'Prefeitura Municipal de São Gabriel da Palha — sistema de NFS-e', 'publico', 'sistema_terceirizado', '8411600', ['portal_prefeitura'], 'aws', ['classico13', 'amazon', { grupo: 'secp256r1' }], { cnpj: '27174127000100' }],
  ['saogabrieldapalha-es.portaltp.com.br', 'Prefeitura Municipal de São Gabriel da Palha — Portal da Transparência', 'publico', 'sistema_terceirizado', '8411600', ['portal_prefeitura'], 'azure', ['classico12', 'digicert', { cifra12: 'ECDHE-RSA-AES128-GCM-SHA256' }], { cnpj: '27174127000100' }],
  ['iprevsaogabrieldapalha-es.portaltp.com.br', 'Instituto de Previdência dos Servidores de São Gabriel da Palha (IPREV) — portal', 'publico', 'autarquia', '8430200', ['portal_prefeitura'], 'azure', ['classico12', 'digicert', { cifra12: 'ECDHE-RSA-AES128-GCM-SHA256' }], { cnpj: null }],
  // ---- daqui em diante tudo é fictício (.example) ----
  ['orgao-publico-a.example', 'Órgão público A (exemplo)', 'publico', 'autarquia', '3600601', ['portal_prefeitura', 'cnpj_email'], 'locaweb', ['classico12', 'sectigo', { legado: true, cifra12: 'ECDHE-RSA-AES256-SHA' }]],
  ['orgao-publico-b.example', 'Órgão público B (exemplo)', 'publico', 'autarquia', '8411600', ['cnpj_email'], 'hostgator', ['classico13', 'cpanel']],
  ['orgao-publico-c.example', 'Órgão público C (exemplo)', 'publico', 'secretaria', '8411600', ['crtsh', 'portal_prefeitura'], 'claro', ['sem_https']],
  ['orgao-publico-d.example', 'Órgão público D (exemplo)', 'publico', 'secretaria', '8411600', ['crtsh'], 'cf', ['pq_cf', 'gts', { cifra: 'aes128' }]],
  ['orgao-publico-e.example', 'Órgão público E (exemplo)', 'publico', 'sistema_terceirizado', '8411600', ['crtsh'], 'regional', ['falha', 'tlsv1 alert protocol version (servidor só aceita SSLv3/TLS 1.0)']],
  ['orgao-publico-f.example', 'Órgão público F (exemplo)', 'publico', 'servico', '8411600', ['crtsh'], 'claro', ['classico13', 'le_rsa', { dias: -12 }]],
  ['orgao-publico-g.example', 'Órgão público G (exemplo)', 'publico', 'sistema_terceirizado', '8411600', ['crtsh'], 'nulo', ['sem_dns']],
  ['orgao-publico-h.example', 'Órgão público H (exemplo)', 'publico', 'camara', '8411600', ['crtsh'], 'google', ['pq_ossl35', 'le_ec']],
  ['orgao-publico-i.example', 'Órgão público I (exemplo)', 'publico', 'escola', '8513900', ['osm'], 'aws', ['classico13', 'amazon', { cifra: 'aes128' }]],
  ['orgao-publico-j.example', 'Órgão público J (exemplo)', 'publico', 'educacao', '8531700', ['osm', 'semente'], 'regional', ['pq_ossl35', 'globalsign4096']],
  ['orgao-publico-k.example', 'Órgão público K (exemplo)', 'publico', 'banco_publico', '6422100', ['osm', 'semente'], 'regional', ['classico13', 'digicert', { grupo: 'secp384r1' }]],
  ['orgao-publico-l.example', 'Órgão público L (exemplo)', 'publico', 'banco_publico', '6422100', ['osm', 'semente'], 'cf', ['pq_prefere_classico', 'digicert']],
  ['orgao-publico-m.example', 'Órgão público M (exemplo)', 'publico', 'empresa_publica', '5310501', ['osm'], 'azure', ['interceptado']],
  ['orgao-publico-n.example', 'Órgão público N (exemplo)', 'publico', 'autarquia', '7210000', ['osm', 'semente'], 'regional', ['desconhecido', 'sectigo']],
  ['orgao-publico-o.example', 'Órgão público O (exemplo)', 'publico', 'autarquia', '8424800', ['osm'], 'cf', ['pq_cf', 'gts']],
  // privados
  ['empresa-a.example', 'Empresa privada A Ltda (exemplo)', 'privado', 'empresa', '1081302', ['cnpj_email'], 'hostinger', ['pq_p256', 'le_ec'], { nome_fantasia: 'Loja A (exemplo)' }],
  ['empresa-b.example', 'Empresa privada B (exemplo)', 'privado', 'cooperativa', '4623108', ['cnpj_email', 'osm'], 'locaweb', ['classico12', 'sectigo', { grupo: 'prime256v1' }]],
  ['empresa-c.example', 'Empresa privada C Ltda (exemplo)', 'privado', 'empresa', '4711302', ['cnpj_email'], 'cf', ['pq_cf', 'gts'], { nome_fantasia: 'Mercado C (exemplo)' }],
  ['empresa-d.example', 'Empresa privada D ME (exemplo)', 'privado', 'empresa', '4771701', ['cnpj_email'], 'hostgator', ['classico13', 'cpanel', { cifra: 'chacha' }], { nome_fantasia: 'Farmácia D (exemplo)' }],
  ['empresa-e.example', 'Empresa privada E (exemplo)', 'privado', 'empresa', '6920601', ['cnpj_email'], 'kinghost', ['classico12', 'le_rsa', { legado: true, cifra12: 'ECDHE-RSA-AES256-SHA384' }]],
  ['empresa-f.example', 'Empresa privada F (exemplo)', 'privado', 'empresa', '6010100', ['osm'], 'hostinger', ['pq_p256', 'le_ec']],
  ['empresa-g.example', 'Empresa privada G Ltda (exemplo)', 'privado', 'empresa', '4530703', ['cnpj_email'], 'hostgator', ['sem_https'], { nome_fantasia: 'Auto Peças G (exemplo)' }],
  ['empresa-h.example', 'Empresa privada H (exemplo)', 'privado', 'telecom', '6110803', ['cnpj_email', 'osm'], 'regional', ['pq_ossl35', 'le_p384']],
  ['empresa-i.example', 'Empresa privada I (exemplo)', 'privado', 'saude', '8630503', ['cnpj_email'], 'google', ['pq_ossl35', 'le_rsa', { cifra: 'aes128' }]],
  ['empresa-j.example', 'Empresa privada J S/A (exemplo)', 'privado', 'empresa', '1052000', ['cnpj_email'], 'aws', ['classico13', 'amazon']],
  ['empresa-k.example', 'Empresa privada K (exemplo)', 'privado', 'empresa', '3101200', ['cnpj_email'], 'locaweb', ['falha', 'handshake timeout (porta 443 sem resposta em 10 s)']],
  ['empresa-l.example', 'Empresa privada L (exemplo)', 'privado', 'empresa', '5510801', ['osm'], 'cf', ['pq_cf', 'gts', { cifra: 'chacha' }], { nome_fantasia: 'Hotel L (exemplo)' }],
  ['empresa-m.example', 'Empresa privada M (exemplo)', 'privado', 'empresa', '6821801', ['cnpj_email'], 'kinghost', ['desconhecido', 'le_rsa']],
  ['empresa-n.example', 'Empresa privada N (exemplo)', 'privado', 'cooperativa_credito', '6424703', ['osm', 'semente'], 'aws', ['pq_mlkem1024', 'digicert']],
  ['empresa-o.example', 'Empresa privada O (exemplo)', 'privado', 'empresa', '8599601', ['cnpj_email'], 'hostgator', ['classico12', 'cpanel', { grupo: 'x25519' }]],
  ['empresa-p.example', 'Empresa privada P (exemplo)', 'privado', 'empresa', '4731800', ['cnpj_email'], 'nulo', ['sem_dns']],
  ['empresa-q.example', 'Empresa privada Q (exemplo)', 'privado', 'empresa', '5812302', ['osm', 'crtsh'], 'cf', ['interceptado']],
  ['empresa-r.example', 'Empresa privada R (exemplo)', 'privado', 'empresa', '4623199', ['cnpj_email'], 'locaweb', ['classico13', 'sectigo', { grupo: 'secp256r1' }]],
  ['empresa-s.example', 'Empresa privada S Ltda (exemplo)', 'privado', 'empresa', '4120400', ['cnpj_email'], 'hostinger', ['classico13', 'le_rsa', { verificacao: 'unable to get local issuer certificate' }], { nome_fantasia: 'Construtora S (exemplo)' }],
  // terceiro setor / desconhecido
  ['entidade-a.example', 'Entidade sem fins lucrativos A (exemplo)', 'terceiro_setor', 'hospital_filantropico', '8610101', ['cnpj_email', 'osm'], 'regional', ['classico12', 'le_rsa', { legado: true }]],
  ['entidade-b.example', 'Entidade sem fins lucrativos B (exemplo)', 'terceiro_setor', 'associacao', '8800600', ['cnpj_email'], 'cf', ['pq_cf', 'gts']],
  ['entidade-c.example', 'Entidade sem fins lucrativos C (exemplo)', 'terceiro_setor', 'religiosa', '9491000', ['osm'], 'hostgator', ['classico13', 'cpanel']],
  ['site-desconhecido.example', '(não identificada — exemplo)', 'desconhecido', 'desconhecido', null, ['crtsh'], 'hostinger', ['pq_ossl35', 'le_ec'], { cnpj: null }],
];

// ---------- localização fictícia ----------
const M_LAT = 1 / 111320;
const M_LON = 1 / (111320 * Math.cos((CENTRO.lat * Math.PI) / 180));
function pontoAleatorio(raioM = 1500) {
  // concentra perto do centro (raiz não aplicada de propósito), como numa cidade pequena
  const r = raioM * Math.pow(rnd(), 0.8);
  const a = rnd() * 2 * Math.PI;
  return { lat: +(CENTRO.lat + r * Math.sin(a) * M_LAT).toFixed(6), lon: +(CENTRO.lon + r * Math.cos(a) * M_LON).toFixed(6) };
}
const BAIRROS = ['CENTRO', 'BAIRRO A (EXEMPLO)', 'BAIRRO B (EXEMPLO)', 'BAIRRO C (EXEMPLO)', 'BAIRRO D (EXEMPLO)'];
function localizacao(i, real) {
  if (real) {
    // domínios reais: posição aproximada no centro, sem endereço inventado
    const p = pontoAleatorio(250);
    return { ...p, endereco: null, bairro: 'CENTRO', precisao: 'bairro' };
  }
  if (i % 11 === 7) return null; // alguns sem geocodificação
  const precisao = pick(['endereco', 'endereco', 'rua', 'rua', 'bairro', 'municipio']);
  const p = precisao === 'municipio' ? { ...CENTRO } : pontoAleatorio();
  return {
    ...p,
    endereco: precisao === 'endereco' ? `Rua Fictícia ${String.fromCharCode(65 + (i % 26))}, ${10 + i * 7} (exemplo)` : precisao === 'rua' ? `Rua Fictícia ${String.fromCharCode(65 + (i % 26))} (exemplo)` : null,
    bairro: precisao === 'municipio' ? null : pick(BAIRROS),
    precisao,
  };
}

// ---------- coleta passiva fictícia (DNS e cabeçalhos HTTP) ----------
const EMAIL = {
  google: { mx: ['aspmx.l.google.com', 'alt1.aspmx.l.google.com'], provedor_email: 'Google Workspace', spf: 'v=spf1 include:_spf.google.com ~all' },
  microsoft: { mx: ['exemplo-com.mail.protection.outlook.com'], provedor_email: 'Microsoft 365', spf: 'v=spf1 include:spf.protection.outlook.com -all' },
  locaweb: { mx: ['mx.a.locaweb.com.br', 'mx.b.locaweb.com.br'], provedor_email: 'Locaweb', spf: 'v=spf1 include:_spf.locaweb.com.br ~all' },
  hostinger: { mx: ['mx1.hostinger.com', 'mx2.hostinger.com'], provedor_email: 'Hostinger', spf: 'v=spf1 include:_spf.mail.hostinger.com ~all' },
  proprio: { mx: ['mail.exemplo.example'], provedor_email: 'próprio', spf: null },
  nenhum: { mx: [], provedor_email: null, spf: null },
};
const DNSPROV = {
  cf: { ns: ['ada.ns.cloudflare.com', 'bob.ns.cloudflare.com'], provedor_dns: 'Cloudflare' },
  locaweb: { ns: ['ns1.locaweb.com.br', 'ns2.locaweb.com.br'], provedor_dns: 'Locaweb' },
  hostgator: { ns: ['ns1.hostgator.com.br', 'ns2.hostgator.com.br'], provedor_dns: 'HostGator' },
  hostinger: { ns: ['ns1.dns-parking.com', 'ns2.dns-parking.com'], provedor_dns: 'Hostinger' },
  aws: { ns: ['ns-1.awsdns-01.org', 'ns-2.awsdns-02.com'], provedor_dns: 'Amazon Route 53' },
  google: { ns: ['ns-cloud-a1.googledomains.com'], provedor_dns: 'Google Cloud DNS' },
  azure: { ns: ['ns1-01.azure-dns.com'], provedor_dns: 'Azure DNS' },
  claro: { ns: ['ns1.provedor-a.example'], provedor_dns: 'Provedor regional A (exemplo)' },
  regional: { ns: ['ns1.provedor-a.example'], provedor_dns: 'Provedor regional A (exemplo)' },
  kinghost: { ns: ['ns1.hospedagem-b.example'], provedor_dns: 'Hospedagem nacional B (exemplo)' },
};
const SERVIDOR = {
  cf: ['cloudflare', null], locaweb: ['Apache', 'PHP/7.4.33'], hostgator: ['Apache', 'PHP/8.1.29'], hostinger: ['LiteSpeed', 'PHP/8.2.20'],
  aws: ['nginx', null], google: ['Google Frontend', null], azure: ['Microsoft-IIS/10.0', 'ASP.NET'], claro: ['Apache/2.4.29 (Ubuntu)', 'PHP/5.6.40'],
  regional: ['nginx/1.18.0', 'PHP/7.2.34'], kinghost: ['Apache', 'PHP/8.0.30'],
};
function passivo(hk, semDns, temSite, i) {
  if (semDns) return null;
  const emailKey = hk === 'cf' || hk === 'google' ? pick(['google', 'google', 'microsoft']) : hk === 'azure' ? 'microsoft' : hk === 'locaweb' ? 'locaweb' : hk === 'hostinger' || hk === 'hostgator' ? pick(['hostinger', 'google', 'nenhum']) : pick(['proprio', 'google', 'nenhum']);
  const e = EMAIL[emailKey];
  const temMx = e.mx.length > 0;
  const dmarcPol = !temMx ? null : pick(['reject', 'quarantine', 'none', 'none', null, null]);
  const [server, powered] = SERVIDOR[hk] ?? ['nginx', null];
  const forte = hk === 'cf' || hk === 'google' || hk === 'aws';
  return {
    dns: {
      mx: e.mx, provedor_email: e.provedor_email,
      spf: e.spf ?? (temMx && rnd() < 0.3 ? 'v=spf1 mx a ?all' : null),
      dmarc: dmarcPol ? `v=DMARC1; p=${dmarcPol}; rua=mailto:dmarc@exemplo.example` : null,
      dmarc_politica: dmarcPol,
      caa: rnd() < 0.25 ? ['0 issue "letsencrypt.org"'] : [],
      ...DNSPROV[hk],
      ipv6: hk === 'cf' || hk === 'google' ? true : rnd() < 0.15,
    },
    http: temSite ? {
      server: rnd() < 0.15 ? null : server,
      x_powered_by: powered && rnd() < 0.85 ? powered : null,
      hsts: forte ? rnd() < 0.7 : rnd() < 0.25,
      csp: rnd() < (forte ? 0.3 : 0.08),
      x_frame_options: rnd() < (forte ? 0.6 : 0.3),
      x_content_type_options: rnd() < (forte ? 0.7 : 0.35),
      referrer_policy: rnd() < (forte ? 0.4 : 0.15),
      alpn: hk === 'claro' || hk === 'regional' ? 'http/1.1' : pick(['h2', 'h2', 'h2', 'http/1.1']),
    } : null,
  };
}

// ---------- campos da rodada 3 (gerador separado para não alterar os valores anteriores) ----------
let seed2 = 7;
const r2 = () => ((seed2 = (seed2 * 1103515245 + 12345) % 2147483648) / 2147483648);
const p2 = (a) => a[Math.floor(r2() * a.length)];
const ehReal = (dom) => !dom.endsWith('.example');

const TIPOS_EVID = {
  rdap_titular_cnpj: 40, pagina_cita_cnpj: 30, pagina_cita_municipio: 15, pagina_cita_nome: 15,
  link_portal_oficial: 35, dominio_oficial_gov: 50, email_cnpj: 25, dominio_compartilhado: -30, fornecedor_compartilhado: -20,
};
const DETALHE_EVID = {
  rdap_titular_cnpj: 'RDAP do registro.br: titular com o mesmo CNPJ (exemplo)',
  pagina_cita_cnpj: 'Rodapé da página inicial cita o CNPJ (exemplo)',
  pagina_cita_municipio: 'Página cita "São Gabriel da Palha" (exemplo)',
  pagina_cita_nome: 'Título da página contém a razão social (exemplo)',
  link_portal_oficial: 'Link a partir do portal da prefeitura (exemplo)',
  dominio_oficial_gov: 'Domínio .gov.br/.leg.br de órgão do município',
  email_cnpj: 'E-mail do cadastro CNPJ usa este domínio (exemplo)',
  dominio_compartilhado: 'Mesmo domínio aparece em CNPJs de outros municípios (exemplo)',
  fornecedor_compartilhado: 'Hospedado em sistema de fornecedor usado por vários órgãos (exemplo)',
};
function validacao(dominio, idx) {
  let tipos;
  if (dominio === 'saogabriel.es.gov.br' || dominio === 'camarasgp.es.gov.br') tipos = ['dominio_oficial_gov', 'link_portal_oficial', 'pagina_cita_municipio'];
  else if (ehReal(dominio)) tipos = ['link_portal_oficial', 'pagina_cita_municipio', 'fornecedor_compartilhado'];
  else if (idx % 13 === 5) tipos = ['dominio_compartilhado', 'pagina_cita_nome']; // descartado
  else if (idx % 13 === 11) tipos = ['dominio_compartilhado']; // descartado
  else if (idx % 7 === 3) tipos = ['pagina_cita_nome']; // não confirmado
  else tipos = p2([['email_cnpj', 'pagina_cita_cnpj', 'pagina_cita_municipio'], ['rdap_titular_cnpj', 'pagina_cita_cnpj'], ['email_cnpj', 'pagina_cita_municipio'], ['email_cnpj'], ['pagina_cita_municipio', 'pagina_cita_nome']]);
  const evidencias = tipos.map((tipo) => ({ tipo, detalhe: DETALHE_EVID[tipo], peso: TIPOS_EVID[tipo] }));
  const pontuacao = evidencias.reduce((s, e) => s + e.peso, 0);
  const status = pontuacao >= 60 ? 'confirmado' : pontuacao >= 30 ? 'provavel' : pontuacao > 0 ? 'nao_confirmado' : 'descartado';
  return { status, pontuacao, evidencias };
}

const GRUPO_MX = { google: ['X25519MLKEM768', true], microsoft: ['X25519', false], locaweb: ['secp256r1', false], hostinger: ['X25519', false], proprio: ['secp384r1', false] };
function emailTls(pas, emailKey) {
  const mx = pas?.dns?.mx ?? [];
  return mx.map((host, i) => {
    if (emailKey === 'proprio' && i === 0 && r2() < 0.5) return { mx: host, starttls: false, pq_suporta: null, grupo_negociado: null, versao: null, cifra: null, erro: null };
    if (r2() < 0.12) return { mx: host, starttls: null, pq_suporta: null, grupo_negociado: null, versao: null, cifra: null, erro: 'timeout na porta 25 (porta 25 bloqueada na rede de medição?)' };
    const [grupo, pq] = GRUPO_MX[emailKey] ?? ['X25519', false];
    return { mx: host, starttls: true, pq_suporta: pq, grupo_negociado: grupo, versao: emailKey === 'proprio' ? 'TLSv1.2' : 'TLSv1.3', cifra: emailKey === 'proprio' ? 'ECDHE-RSA-AES256-GCM-SHA384' : 'TLS_AES_256_GCM_SHA384', erro: null };
  });
}
function dnsExtra(pas) {
  const spf = pas?.dns?.spf ?? null;
  const q = spf ? (spf.match(/([-~?+])all/) ?? [])[1] : null;
  return {
    dnssec: r2() < 0.2,
    mta_sts: (pas?.dns?.mx ?? []).length && r2() < 0.12 ? 'v=STSv1; id=20260101' : null,
    tls_rpt: (pas?.dns?.mx ?? []).length && r2() < 0.1 ? 'v=TLSRPTv1; rua=mailto:tlsrpt@exemplo.example' : null,
    dkim_seletores: (pas?.dns?.mx ?? []).length && r2() < 0.55 ? [p2(['google', 'selector1', 'default', 'k1'])] : [],
    spf_qualificador: q ? `${q}all` : null,
  };
}
const CMS = [['WordPress', '6.6.2'], ['WordPress', '5.8.1'], ['Joomla', '3.10.12'], ['Drupal', '7.98'], [null, null], [null, null], ['Wix', null]];
const LIBS = [['jQuery', '1.12.4', true], ['jQuery', '3.7.1', false], ['Bootstrap', '3.3.7', true], ['Bootstrap', '5.3.3', false], ['jQuery UI', '1.12.1', true], ['Font Awesome', '4.7.0', false]];
const RASTREADORES = ['Google Analytics', 'Google Tag Manager', 'Meta Pixel', 'Hotjar', 'YouTube (incorporado)'];
const CAS_CT = ["Let's Encrypt", 'Sectigo', 'DigiCert', 'Google Trust Services', 'GlobalSign', 'Amazon'];
function enriquecimento(dominio, temSite, semDns, idx) {
  if (semDns) return { ct: null, pagina: null, rdap: null, internetdb: null, reputacao: null, wayback: null, erros: ['sem DNS: enriquecimento pulado'] };
  const nCerts = 2 + Math.floor(r2() * 40);
  const ca1 = p2(CAS_CT);
  const emissores = { [ca1]: Math.ceil(nCerts * 0.8) };
  if (r2() < 0.4) emissores[p2(CAS_CT.filter((c) => c !== ca1))] = Math.max(1, Math.floor(nCerts * 0.2));
  const primeiroAno = 2008 + Math.floor(r2() * 17);
  const [cms, cmsVer] = temSite ? p2(CMS) : [null, null];
  const libs = temSite ? [p2(LIBS), ...(r2() < 0.5 ? [p2(LIBS)] : [])].map(([nome, versao, desatualizada]) => ({ nome, versao, desatualizada })) : [];
  const rastreadores = temSite ? RASTREADORES.filter(() => r2() < 0.3) : [];
  const totalCookies = temSite ? Math.floor(r2() * 9) : 0;
  const diasExp = Math.floor(r2() * 700) - 15;
  const anoWb = 1999 + Math.floor(r2() * 26);
  const portasExtras = [21, 22, 3306, 8080, 2083, 25, 110, 143, 3389];
  return {
    ct: { certificados: nCerts, emissores, primeiro: `${primeiroAno}-0${1 + Math.floor(r2() * 9)}-15`, ultimo: '2026-11-20', subdominios: ehReal(dominio) ? [] : [`www.${dominio}`, ...(r2() < 0.4 ? [`mail.${dominio}`] : [])] },
    pagina: temSite ? {
      titulo: `Página inicial (exemplo)`,
      cms, cms_versao: cmsVer, bibliotecas: libs, rastreadores,
      cookies: { total: totalCookies, sem_secure: totalCookies ? Math.floor(r2() * (totalCookies + 1)) : 0, sem_httponly: totalCookies ? Math.floor(r2() * (totalCookies + 1)) : 0, sem_samesite: totalCookies ? Math.floor(r2() * (totalCookies + 1)) : 0 },
      conteudo_misto: r2() < 0.15, security_txt: r2() < 0.08, politica_privacidade: r2() < 0.35, banner_cookies: r2() < 0.25,
    } : null,
    rdap: ehReal(dominio) && dominio.endsWith('.gov.br') ? { criado: '2005-03-10', expira: null, dias_para_expirar: null, status: ['active'], titular: 'pessoa_juridica' }
      : { criado: `${primeiroAno}-05-02`, expira: new Date(Date.parse('2026-12-04') + diasExp * 86400000).toISOString().slice(0, 10), dias_para_expirar: diasExp, status: diasExp < 0 ? ['active', 'pending delete'] : ['active'], titular: p2(['pessoa_juridica', 'pessoa_juridica', 'pessoa_juridica', 'pessoa_fisica', 'desconhecido']) },
    internetdb: r2() < 0.85 ? { portas: [80, 443, ...portasExtras.filter(() => r2() < 0.12)], cves_total: r2() < 0.3 ? Math.floor(r2() * 25) : 0, tags: r2() < 0.2 ? ['cdn'] : [] } : null,
    reputacao: { listado: r2() < 0.05, listas: [] },
    wayback: r2() < 0.9 ? { primeiro_registro: `${anoWb}-0${1 + (idx % 9)}-01`, capturas_aprox: Math.floor(r2() * 3000) } : null,
    erros: r2() < 0.1 ? ['wayback: tempo esgotado (exemplo)'] : [],
  };
}

const dominios = L.map(([dominio, entidade, setor, categoria, cnae, fontes, hk, [perfil, a, b], extra = {}], idx) => {
  const h = HOST[hk];
  let t;
  if (perfil === 'sem_https') t = vazio('sem_https', 'porta 443 fechada (connection refused)');
  else if (perfil === 'falha') t = vazio('falha', a);
  else if (perfil === 'sem_dns') t = vazio('sem_dns', 'NXDOMAIN');
  else if (perfil === 'interceptado') t = interceptado();
  else t = tls(perfil, a, b);
  const semDns = perfil === 'sem_dns';
  const ips = semDns ? [] : [ip(h.ip), ...(hk === 'cf' ? [ip('192.0.2')] : [])];
  const https = t.status === 'ok' || t.status === 'interceptado';
  const hsts = https && (hk === 'cf' ? rnd() < 0.6 : rnd() < 0.3) ? pick(['max-age=31536000', 'max-age=31536000; includeSubDomains', 'max-age=15552000']) : null;
  const real = !dominio.endsWith('.example');
  const temSite = !(semDns || perfil === 'falha');
  const pas = passivo(hk, semDns, temSite, idx);
  if (pas) {
    const chaveEmail = Object.entries(EMAIL).find(([, e]) => e.provedor_email === pas.dns.provedor_email && JSON.stringify(e.mx) === JSON.stringify(pas.dns.mx))?.[0] ?? 'nenhum';
    Object.assign(pas.dns, dnsExtra(pas));
    pas.email_tls = emailTls(pas, chaveEmail);
  }
  if (pas?.http) pas.http.hsts = Boolean(hsts);
  return {
    dominio,
    host_testado: dominio.endsWith('.example') ? `www.${dominio}` : dominio,
    entidade,
    nome_fantasia: extra.nome_fantasia ?? null,
    cnpj: 'cnpj' in extra ? extra.cnpj : cnpj(),
    setor, categoria, cnae, fontes,
    dns: { ok: !semDns, ips },
    hospedagem: semDns ? { asn: null, org: null, pais: null } : { asn: h.asn, org: h.org, pais: h.pais },
    site: semDns || perfil === 'falha'
      ? { ok: false, http_status: null, url_final: null, http_redireciona_https: null, hsts: null }
      : { ok: true, http_status: 200, url_final: `${https ? 'https' : 'http'}://${dominio}/`, http_redireciona_https: https ? rnd() < 0.8 : false, hsts },
    tls: t,
    localizacao: localizacao(idx, real),
    validacao: validacao(dominio, idx),
    enriquecimento: enriquecimento(dominio, temSite, semDns, idx),
    passivo: pas,
  };
});

const doc = {
  gerado_em: '2026-12-04T15:00:00Z',
  municipio: 'São Gabriel da Palha - ES',
  ponto_de_medicao: {
    descricao: 'EXEMPLO FICTÍCIO — nenhum dado de TLS deste arquivo foi medido',
    openssl: 'OpenSSL 3.5.7',
    interceptacao_detectada: false,
  },
  metodologia: 'DADOS DE EXEMPLO: os resultados de TLS são inventados. Apenas os 5 domínios públicos reais (prefeitura, câmara, NFS-e, transparência e IPREV) existem; os demais são fictícios (.example). Domínios descobertos via CNPJ (e-mail), portal da prefeitura, OSM e crt.sh. Para cada host: handshake oferecendo apenas grupos PQ/híbridos (suporta) e handshake com PQ primeiro e clássicos depois (negociado), como no artigo de referência.',
  dominios,
};
writeFileSync(out, JSON.stringify(doc, null, 2) + '\n', 'utf8');
console.log(`${dominios.length} domínios -> ${out}`);

// ---------- empresas_mapa.exemplo.json: pontos anônimos (sem nome, sem CNPJ) ----------
const SECOES = ['G', 'G', 'G', 'G', 'S', 'S', 'I', 'C', 'F', 'H', 'M', 'N', 'Q', 'P', 'A', 'K', 'L', 'J', 'O'];
const pontos = [];
const TOTAL = 1850;
for (let i = 0; i < TOTAL; i++) {
  const precisao = pick(['endereco', 'rua', 'rua', 'rua', 'bairro', 'bairro', 'municipio']);
  const p = precisao === 'municipio' ? { ...CENTRO } : pontoAleatorio();
  const secao = pick(SECOES);
  const setor = secao === 'O' ? 'publico' : secao === 'S' && rnd() < 0.3 ? 'terceiro_setor' : rnd() < 0.02 ? 'outro' : 'privado';
  const chanceSite = secao === 'J' || secao === 'K' ? 0.4 : secao === 'O' ? 0.6 : secao === 'G' ? 0.06 : 0.1;
  pontos.push({ ...p, setor, cnae_secao: secao, tem_site: rnd() < chanceSite, precisao });
}
const mapa = { gerado_em: doc.gerado_em, exemplo: true, total: pontos.length, pontos };
writeFileSync(outMapa, JSON.stringify(mapa) + '\n', 'utf8');
console.log(`${pontos.length} pontos -> ${outMapa}`);

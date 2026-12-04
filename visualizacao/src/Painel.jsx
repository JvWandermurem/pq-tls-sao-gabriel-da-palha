// Painel lateral deslizante com todos os campos de um domínio.
import { Fragment, useEffect, useRef } from 'react';
import { SETORES, STATUS, CLASSES_PQ, PRECISAO, VALIDACAO, EVIDENCIAS, classeMx, ehBloqueioPorta25, ehGrupoPQ, ehVersaoLegada, ehSoftwareAntigo } from './dados.js';

const fmt = (v) => {
  if (v === null || v === undefined || v === '') return '—';
  if (v === true) return 'sim';
  if (v === false) return 'não';
  if (Array.isArray(v)) return v.length ? v.join(', ') : '—';
  return String(v);
};

function Bloco({ titulo, pares }) {
  return (
    <section className="pn-bloco">
      <h3>{titulo}</h3>
      <dl>
        {pares.map(([k, v, classe]) => (
          <Fragment key={k}>
            <dt>{k}</dt>
            <dd className={classe ?? ''}>{fmt(v)}</dd>
          </Fragment>
        ))}
      </dl>
    </section>
  );
}

function BlocoValidacao({ d }) {
  const v = d.validacao;
  return (
    <section className="pn-bloco">
      <h3>Validação de titularidade</h3>
      <p className={`pn-val val-${d._validacao}`}>
        <strong>{VALIDACAO[d._validacao].rotulo}</strong>
        {v?.pontuacao != null && <span className="mono"> · pontuação {v.pontuacao}</span>}
        {d._validacao === 'descartado' && <span> · fora de todas as estatísticas</span>}
        {d._validacao === 'nao_confirmado' && <span> · só entra nas contas com “incluir não confirmados”</span>}
      </p>
      {v?.evidencias?.length ? (
        <ul className="pn-evid">
          {v.evidencias.map((e, i) => (
            <li key={i}>
              <span className={`peso mono ${e.peso < 0 ? 'neg' : ''}`}>{e.peso > 0 ? `+${e.peso}` : e.peso}</span>
              <span>
                <strong>{EVIDENCIAS[e.tipo] ?? e.tipo}</strong>
                {e.detalhe && <span className="pn-evid-det">{e.detalhe}</span>}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p className="vazio">Sem evidências registradas.</p>
      )}
    </section>
  );
}

function BlocoEmail({ lista }) {
  if (!Array.isArray(lista) || !lista.length) return null;
  return (
    <section className="pn-bloco">
      <h3>E-mail (SMTP/STARTTLS)</h3>
      <table className="pn-tab">
        <thead>
          <tr>
            <th scope="col">MX</th>
            <th scope="col">Situação</th>
            <th scope="col">Grupo · versão</th>
          </tr>
        </thead>
        <tbody>
          {lista.map((m, i) => {
            const c = classeMx(m);
            const rot = c === 'pq' ? 'PQ' : c === 'classico' ? 'clássico' : c === 'sem_starttls' ? 'sem STARTTLS' : m.erro && ehBloqueioPorta25(m.erro) ? 'indeterminado (porta 25)' : 'indeterminado';
            return (
              <tr key={i}>
                <td className="mono quebra">{m.mx}</td>
                <td className={c === 'pq' ? 'txt-pq' : c === 'sem_starttls' ? 'txt-critico' : ''}>{rot}</td>
                <td className="mono">{[m.grupo_negociado, m.versao].filter(Boolean).join(' · ') || '—'}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </section>
  );
}

function BlocoEnriquecimento({ e }) {
  if (!e) return null;
  const pg = e.pagina;
  const libs = pg?.bibliotecas ?? [];
  return (
    <>
      <Bloco
        titulo="Certificados (CT), registro e histórico"
        pares={[
          ['Certificados no CT', e.ct?.certificados, 'mono'],
          ['CAs', e.ct ? Object.entries(e.ct.emissores ?? {}).map(([k, n]) => `${k} (${n})`) : null],
          ['Primeiro / último', e.ct ? `${e.ct.primeiro ?? '—'} / ${e.ct.ultimo ?? '—'}` : null, 'mono'],
          ['Subdomínios no CT', e.ct?.subdominios, 'mono'],
          ['Registro criado', e.rdap?.criado, 'mono'],
          ['Vencimento do registro', e.rdap ? 'omitido por ética de divulgação' : null, 'txt-omitido'],
          ['Titular', e.rdap ? { pessoa_juridica: 'pessoa jurídica', pessoa_fisica: 'pessoa física', desconhecido: 'desconhecido' }[e.rdap.titular] ?? e.rdap.titular : null],
          ['Wayback: primeiro registro', e.wayback?.primeiro_registro, 'mono'],
          ['Wayback: capturas', e.wayback?.capturas_aprox, 'mono'],
        ]}
      />
      {pg && (
        <Bloco
          titulo="Página inicial"
          pares={[
            ['Título', pg.titulo],
            ['CMS', pg.cms ? `${pg.cms}${pg.cms_versao ? ` ${pg.cms_versao}` : ''}` : null],
            ['Bibliotecas', libs.map((b) => `${b.nome}${b.versao ? ` ${b.versao}` : ''}${b.desatualizada ? ' (desatualizada)' : ''}`), libs.some((b) => b.desatualizada) ? 'txt-critico' : ''],
            ['Rastreadores', pg.rastreadores],
            ['Política de privacidade', pg.politica_privacidade, (pg.rastreadores ?? []).length && !pg.politica_privacidade ? 'txt-critico' : ''],
            ['Aviso de cookies', pg.banner_cookies],
            ['Cookies', pg.cookies ? `${pg.cookies.total} (sem Secure ${pg.cookies.sem_secure}, sem HttpOnly ${pg.cookies.sem_httponly}, sem SameSite ${pg.cookies.sem_samesite})` : null],
            ['Conteúdo misto', pg.conteudo_misto, pg.conteudo_misto ? 'txt-critico' : ''],
            ['security.txt', pg.security_txt],
          ]}
        />
      )}
      <section className="pn-bloco">
        <h3>Exposição de rede e reputação</h3>
        <p className="pn-omitido">Dados de exposição omitidos por ética de divulgação. Veja os agregados por setor na seção 04.</p>
      </section>
      {(e.erros ?? []).length > 0 && <p className="pn-erros">Fontes indisponíveis na coleta: {e.erros.join('; ')}</p>}
    </>
  );
}

export default function Painel({ dominio, aoFechar }) {
  const aberto = Boolean(dominio);
  // Mantém o último domínio durante a animação de saída.
  const ultimo = useRef(null);
  if (dominio) ultimo.current = dominio;
  const d = dominio ?? ultimo.current;
  const fechar = useRef(null);
  const origem = useRef(null);

  useEffect(() => {
    if (!aberto) return undefined;
    origem.current = document.activeElement;
    fechar.current?.focus({ preventScroll: true });
    const tecla = (e) => e.key === 'Escape' && aoFechar();
    document.addEventListener('keydown', tecla);
    return () => {
      document.removeEventListener('keydown', tecla);
      if (origem.current && document.contains(origem.current)) origem.current.focus({ preventScroll: true });
    };
  }, [aberto, d?.dominio, aoFechar]);

  const t = d?.tls ?? {};
  const pq = t.pq ?? {};
  const c = t.certificado ?? {};
  const dns = d?.passivo?.dns ?? {};
  const http = d?.passivo?.http ?? {};
  const loc = d?.localizacao ?? {};

  return (
    <>
      <div className={`painel-fundo ${aberto ? 'aberto' : ''}`} onClick={aoFechar} aria-hidden="true" />
      <aside className={`painel ${aberto ? 'aberto' : ''}`} role="dialog" aria-modal="false" aria-labelledby="painel-titulo" aria-hidden={!aberto} inert={!aberto}>
        {d && (
          <>
            <header className="pn-cab">
              <div>
                <p className="pn-setor">
                  {SETORES[d._setor] ?? d._setor}
                  {d.categoria ? ` · ${d.categoria.replace(/_/g, ' ')}` : ''}
                </p>
                <h2 id="painel-titulo">{d.entidade ?? d.dominio}</h2>
                {d.nome_fantasia && <p className="pn-fantasia">{d.nome_fantasia}</p>}
                <p className="pn-dominio mono">{d.dominio}</p>
              </div>
              <button ref={fechar} type="button" className="pn-fechar" onClick={aoFechar} aria-label="Fechar detalhe">
                ×
              </button>
            </header>

            <div className={`pn-veredito v-${d._classePQ}`}>
              <span className="pn-v-rotulo">{CLASSES_PQ[d._classePQ].rotulo}</span>
              <span className="pn-v-texto">
                {d._okTls
                  ? d._negociaPQ
                    ? `Negocia ${d._grupo} quando o cliente oferece PQ e clássicos.`
                    : d._suporta
                      ? `Aceita PQ, mas na negociação normal escolhe ${d._grupo ?? 'um grupo clássico'}.`
                      : `Negocia ${d._grupo ?? 'grupo não registrado'}${d._suporta === false ? ' e recusa handshake só com grupos PQ' : ''}.`
                  : `${STATUS[d._status] ?? d._status}${t.erro ? `: ${t.erro}` : ''}`}
              </span>
            </div>

            <div className="pn-corpo">
              <BlocoValidacao d={d} />
              <Bloco
                titulo="TLS e pós-quântico"
                pares={[
                  ['Status', STATUS[t.status] ?? t.status, t.status && t.status !== 'ok' ? 'txt-critico' : ''],
                  ['Erro', t.erro, t.erro ? 'txt-critico' : ''],
                  ['Suporta PQ', pq.suporta == null ? 'indeterminado' : pq.suporta],
                  ['Grupo negociado', pq.grupo_negociado, ehGrupoPQ(pq.grupo_negociado) ? 'mono txt-pq' : 'mono'],
                  ['Grupos PQ aceitos', pq.grupos_pq_aceitos, 'mono'],
                  ['Versão', t.versao, 'mono'],
                  ['Versões aceitas', t.versoes_aceitas, (t.versoes_aceitas ?? []).some(ehVersaoLegada) ? 'mono txt-critico' : 'mono'],
                  ['Suíte', t.cifra, 'mono'],
                  ['Cifra simétrica', t.cifra_simetrica, 'mono'],
                  ['Hash', t.hash, 'mono'],
                  ['Suíte TLS 1.2', t.cifra_tls12, 'mono'],
                  ['Assinatura', t.assinatura_handshake, 'mono'],
                ]}
              />
              <Bloco
                titulo="Certificado"
                pares={[
                  ['Emissor', c.emissor],
                  ['Chave', c.chave, 'mono'],
                  ['Assinatura', c.assinatura, 'mono'],
                  ['Válido até', c.valido_ate, 'mono'],
                  ['Dias restantes', c.dias_restantes, c.dias_restantes != null && c.dias_restantes < 0 ? 'mono txt-critico' : 'mono'],
                  ['Verificação', c.verificacao, c.verificacao && c.verificacao !== 'ok' ? 'txt-critico' : ''],
                ]}
              />
              {d.passivo && (
                <Bloco
                  titulo="Higiene passiva"
                  pares={[
                    ['E-mail (MX)', dns.provedor_email ?? (dns.mx?.length ? 'outro' : 'sem MX')],
                    ['MX', dns.mx, 'mono'],
                    ['SPF', dns.spf, dns.mx?.length && !dns.spf ? 'mono txt-critico' : 'mono'],
                    ['DMARC', dns.dmarc_politica ?? (dns.mx?.length ? 'ausente' : null), dns.mx?.length && (!dns.dmarc_politica || dns.dmarc_politica === 'none') ? 'mono txt-critico' : 'mono'],
                    ['SPF: qualificador', dns.spf_qualificador, dns.spf_qualificador === '+all' || dns.spf_qualificador === '?all' || dns.spf_qualificador === '~all' ? 'mono txt-critico' : 'mono'],
                    ['DKIM (seletores)', dns.dkim_seletores, 'mono'],
                    ['MTA-STS', dns.mta_sts, 'mono'],
                    ['TLS-RPT', dns.tls_rpt, 'mono'],
                    ['DNSSEC', dns.dnssec],
                    ['CAA', dns.caa, 'mono'],
                    ['DNS (NS)', dns.provedor_dns ?? dns.ns],
                    ['IPv6', dns.ipv6],
                    ['Servidor', http.server, ehSoftwareAntigo(http.server) ? 'mono txt-critico' : 'mono'],
                    ['X-Powered-By', http.x_powered_by, ehSoftwareAntigo(http.x_powered_by) ? 'mono txt-critico' : 'mono'],
                    ['HSTS', http.hsts],
                    ['CSP', http.csp],
                    ['X-Frame-Options', http.x_frame_options],
                    ['X-Content-Type-Options', http.x_content_type_options],
                    ['Referrer-Policy', http.referrer_policy],
                    ['ALPN', http.alpn, 'mono'],
                  ]}
                />
              )}
              <BlocoEmail lista={d.passivo?.email_tls} />
              <BlocoEnriquecimento e={d.enriquecimento} />
              <Bloco
                titulo="Site, DNS e hospedagem"
                pares={[
                  ['Host testado', d.host_testado, 'mono'],
                  ['Responde', d.site?.ok],
                  ['HTTP status', d.site?.http_status, 'mono'],
                  ['URL final', d.site?.url_final, 'mono quebra'],
                  ['HTTP → HTTPS', d.site?.http_redireciona_https],
                  ['IPs', d.dns?.ips, 'mono'],
                  ['ASN', d.hospedagem?.asn, 'mono'],
                  ['Organização', d.hospedagem?.org],
                  ['País', d.hospedagem?.pais, 'mono'],
                ]}
              />
              <Bloco
                titulo="Identificação e localização"
                pares={[
                  ['Razão social', d.entidade],
                  ['Nome fantasia', d.nome_fantasia],
                  ['CNPJ', d.cnpj, 'mono'],
                  ['CNAE', d.cnae, 'mono'],
                  ['Fontes', d.fontes],
                  ['Endereço', loc.endereco],
                  ['Bairro', loc.bairro],
                  ['Precisão', PRECISAO[loc.precisao] ?? loc.precisao],
                  ['Coordenadas', Number.isFinite(loc.lat) ? `${loc.lat.toFixed(5)}, ${loc.lon.toFixed(5)}` : null, 'mono'],
                ]}
              />
            </div>
          </>
        )}
      </aside>
    </>
  );
}

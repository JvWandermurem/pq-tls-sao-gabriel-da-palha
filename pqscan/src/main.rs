//! pqscan: mede a troca de chaves pós-quântica (ML-KEM) no TLS de uma lista de domínios.
//!
//! Para cada domínio, em paralelo:
//!   1. DNS do nome e, se falhar o TLS, do www. (como no artigo da ERRC 2026);
//!   2. sonda "artigo": oferece grupos PQ, depois híbridos, depois clássicos, e registra o grupo NEGOCIADO;
//!   3. sonda "suporte PQ": oferece SÓ grupos PQ/híbridos em TLS 1.3. Se o servidor aceita, ele SUPORTA PQ,
//!      mesmo que prefira um grupo clássico quando pode escolher (é o que o artigo não consegue ver);
//!   4. cada grupo PQ sozinho, para listar todos os aceitos;
//!   5. versões aceitas (TLS 1.0, 1.1, 1.2, 1.3), suíte, cifra simétrica, hash, assinatura do handshake,
//!      chave e assinatura do certificado;
//!   6. HTTP: redireciona para HTTPS? HSTS? URL final;
//!   7. hospedagem (ASN) dos IPs, em lote, no fim.
//!
//! As sondas TLS usam o binário do OpenSSL 3.5+, o mesmo do artigo. O paralelismo vem do tokio:
//! muitos hosts ao mesmo tempo, com um semáforo global limitando os processos openssl simultâneos.
//!
//! Cuidado com proxies que inspecionam TLS (Netskope, Zscaler...): eles respondem no lugar do servidor.
//! O scanner detecta isso pela cadeia de certificados e marca o domínio como "interceptado".

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use clap::Parser;
use futures::future::join_all;
use regex::Regex;
use serde::{Deserialize, Serialize};
use tokio::process::Command;
use tokio::sync::Semaphore;

const GRUPOS_ARTIGO: &str = "MLKEM512:MLKEM768:MLKEM1024:SecP256r1MLKEM768:X25519MLKEM768:SecP384r1MLKEM1024:\
X25519:secp256r1:secp384r1:secp521r1:x448:ffdhe2048:ffdhe3072:ffdhe4096";
const GRUPOS_PQ: [&str; 6] = ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024"];
const CANARIO_PQ: &str = "pq.cloudflareresearch.com";
const AGENTE: &str = "pesquisa-academica-pq-tls/0.1";

/// Fragmentos de nomes de CAs de proxies que inspecionam TLS.
const CAS_INTERCEPTACAO: [&str; 16] = [
    "netskope", "zscaler", "fortinet", "fortigate", "palo alto", "bluecoat", "blue coat", "sophos",
    "forcepoint", "cisco umbrella", "checkpoint", "check point", "kaspersky", "eset ssl", "avast", "mitmproxy",
];

#[derive(Parser, Debug)]
#[command(version, about = "Scanner paralelo de TLS pós-quântico")]
struct Args {
    /// CSV de entrada: dominio,entidade,cnpj,setor,categoria,cnae,fontes
    #[arg(long, default_value = "../dados/dominios.csv")]
    entrada: PathBuf,
    /// JSON de saída (formato lido pela visualização)
    #[arg(long, default_value = "../dados/resultados.json")]
    saida: PathBuf,
    /// Cópia extra do JSON (ex.: ../visualizacao/public/resultados.json)
    #[arg(long)]
    publicar: Option<PathBuf>,
    /// Binário do OpenSSL 3.5+ (padrão: $OPENSSL, o do Git for Windows, ou "openssl")
    #[arg(long)]
    openssl: Option<String>,
    /// Arquivo de CAs para a verificação do certificado (opcional)
    #[arg(long)]
    cafile: Option<String>,
    /// Domínios testados ao mesmo tempo
    #[arg(long, default_value_t = 48)]
    hosts_paralelos: usize,
    /// Processos openssl simultâneos (todas as sondas somadas)
    #[arg(long, default_value_t = 96)]
    openssl_paralelos: usize,
    /// Tempo máximo de cada sonda, em segundos
    #[arg(long, default_value_t = 12)]
    timeout: u64,
    /// Não consulta o ASN dos IPs (ip-api.com)
    #[arg(long)]
    sem_asn: bool,
    /// Não testa o TLS dos servidores de e-mail (STARTTLS na porta 25)
    #[arg(long)]
    sem_email: bool,
    /// Não faz as verificações HTTP (redirecionamento, HSTS)
    #[arg(long)]
    sem_http: bool,
    /// Aborta se detectar um proxy interceptando o TLS
    #[arg(long)]
    exigir_rede_limpa: bool,
    /// Texto livre sobre o ponto de medição (rede, cidade, provedor)
    #[arg(long, default_value = "")]
    ponto: String,
    /// Testa só os N primeiros domínios (para ensaio)
    #[arg(long)]
    limite: Option<usize>,
}

#[derive(Deserialize, Debug, Clone)]
struct Linha {
    dominio: String,
    #[serde(default)]
    entidade: String,
    #[serde(default)]
    cnpj: String,
    #[serde(default)]
    setor: String,
    #[serde(default)]
    categoria: String,
    #[serde(default)]
    cnae: String,
    #[serde(default)]
    fontes: String,
}

// ---------------------------------------------------------------- saída (contrato com a visualização)

#[derive(Serialize)]
struct Resultado {
    gerado_em: String,
    municipio: String,
    ponto_de_medicao: Ponto,
    metodologia: String,
    duracao_segundos: f64,
    dominios: Vec<Registro>,
}

#[derive(Serialize)]
struct Ponto {
    descricao: String,
    openssl: String,
    interceptacao_detectada: bool,
    canario: String,
}

#[derive(Serialize, Default)]
struct Registro {
    dominio: String,
    host_testado: String,
    entidade: Option<String>,
    cnpj: Option<String>,
    setor: String,
    categoria: Option<String>,
    cnae: Option<String>,
    fontes: Vec<String>,
    dns: Dns,
    hospedagem: Hospedagem,
    site: Site,
    tls: Tls,
    passivo: Passivo,
}

/// Informações coletadas sem sondar nada além do que um navegador ou resolvedor DNS já faria.
#[derive(Serialize, Default)]
struct Passivo {
    dns: DnsPassivo,
    http: HttpPassivo,
    /// TLS do servidor de e-mail (STARTTLS na porta 25) dos dois MX de maior prioridade.
    email_tls: Vec<EmailTls>,
}

#[derive(Serialize, Default, Clone)]
struct EmailTls {
    mx: String,
    /// true = anunciou e completou STARTTLS; false = não oferece STARTTLS; null = não deu para testar
    starttls: Option<bool>,
    pq_suporta: Option<bool>,
    grupo_negociado: Option<String>,
    versao: Option<String>,
    cifra: Option<String>,
    erro: Option<String>,
}

#[derive(Serialize, Default)]
struct DnsPassivo {
    mx: Vec<String>,
    provedor_email: Option<String>,
    spf: Option<String>,
    dmarc: Option<String>,
    dmarc_politica: Option<String>,
    caa: Vec<String>,
    ns: Vec<String>,
    provedor_dns: Option<String>,
    ipv6: bool,
    /// Há registro DS na zona-pai (a zona é assinada e a cadeia DNSSEC existe).
    dnssec: bool,
    mta_sts: Option<String>,
    tls_rpt: Option<String>,
    dkim_seletores: Vec<String>,
    /// Qualificador do mecanismo "all" do SPF: -all (rígido), ~all/?all (fraco), +all (crítico).
    spf_qualificador: Option<String>,
}

#[derive(Serialize, Default)]
struct HttpPassivo {
    server: Option<String>,
    x_powered_by: Option<String>,
    hsts: bool,
    csp: bool,
    x_frame_options: bool,
    x_content_type_options: bool,
    referrer_policy: bool,
    alpn: Option<String>,
}

#[derive(Serialize, Default)]
struct Dns {
    ok: bool,
    ips: Vec<String>,
}

#[derive(Serialize, Default, Clone)]
struct Hospedagem {
    asn: Option<String>,
    org: Option<String>,
    pais: Option<String>,
}

#[derive(Serialize, Default)]
struct Site {
    ok: bool,
    http_status: Option<u16>,
    url_final: Option<String>,
    http_redireciona_https: Option<bool>,
    hsts: Option<String>,
}

#[derive(Serialize, Default)]
struct Tls {
    status: String,
    erro: Option<String>,
    pq: Pq,
    versao: Option<String>,
    versoes_aceitas: Vec<String>,
    cifra: Option<String>,
    cifra_simetrica: Option<String>,
    hash: Option<String>,
    cifra_tls12: Option<String>,
    assinatura_handshake: Option<String>,
    certificado: Option<Certificado>,
}

#[derive(Serialize, Default)]
struct Pq {
    suporta: Option<bool>,
    grupo_negociado: Option<String>,
    grupos_pq_aceitos: Vec<String>,
}

#[derive(Serialize, Default, Clone)]
struct Certificado {
    emissor: Option<String>,
    chave: Option<String>,
    assinatura: Option<String>,
    hash_assinatura: Option<String>,
    valido_ate: Option<String>,
    dias_restantes: Option<i64>,
    verificacao: Option<String>,
}

// ---------------------------------------------------------------- uma sonda openssl s_client

#[derive(Default, Debug, Clone)]
struct Sonda {
    ok: bool,
    protocolo: Option<String>,
    cifra: Option<String>,
    grupo: Option<String>,
    assinatura: Option<String>,
    digest: Option<String>,
    verificacao: Option<String>,
    emissor: Option<String>,
    chave: Option<String>,
    sigalg: Option<String>,
    nao_depois: Option<String>,
    interceptado: bool,
    alpn: Option<String>,
    erro: Option<String>,
}

struct Ctx {
    openssl: String,
    cafile: Option<String>,
    timeout: Duration,
    sem: Semaphore,
    dns: Resolvedor,
}

fn re(p: &str) -> Regex {
    Regex::new(p).unwrap()
}

macro_rules! regex_static {
    ($nome:ident, $padrao:expr) => {
        fn $nome() -> &'static Regex {
            static R: OnceLock<Regex> = OnceLock::new();
            R.get_or_init(|| re($padrao))
        }
    };
}
regex_static!(re_novo, r"New, (\S+), Cipher is (\S+)");
regex_static!(re_grupo, r"Negotiated TLS1\.3 group: *(\S+)");
regex_static!(re_temp, r"(?:Peer|Server) Temp Key: *(.+)");
regex_static!(re_assin, r"Peer signature type: *(\S+)");
regex_static!(re_digest, r"Peer signing digest: *(\S+)");
regex_static!(re_verif, r"Verification(?: error)?: *(.+)");
regex_static!(re_cadeia, r"(?m)^ *(\d+) s:(.*)\n *i:(.*)\n(?: *a:(.*)\n)?(?: *v:(.*)\n)?");
regex_static!(re_erro_ssl, r"error:[0-9A-Fa-f]+:[^:]*:[^:]*:([^:\n]+)");
regex_static!(re_cn, r"CN *= *([^,/]+)");
regex_static!(re_o, r"O *= *([^,/]+)");
regex_static!(re_alpn, r"ALPN protocol: *(\S+)");

fn normaliza_grupo(temp: &str) -> String {
    // "X25519, 253 bits" | "ECDH, prime256v1, 256 bits" | "DH, 2048 bits"
    let partes: Vec<&str> = temp.split(',').map(|s| s.trim()).collect();
    let g = match partes.first().copied() {
        Some("ECDH") => partes.get(1).copied().unwrap_or("ECDH"),
        Some("DH") => return format!("DH {}", partes.get(1).copied().unwrap_or("")).trim().to_string(),
        Some(x) => x,
        None => "",
    };
    match g {
        "prime256v1" => "secp256r1".into(),
        other => other.to_string(),
    }
}

fn analisa(saida: &str) -> Sonda {
    let mut s = Sonda::default();
    if let Some(c) = re_novo().captures(saida) {
        if &c[2] != "(NONE)" {
            s.ok = true;
            s.protocolo = Some(c[1].to_string());
            s.cifra = Some(c[2].to_string());
        }
    }
    s.grupo = re_grupo()
        .captures(saida)
        .map(|c| c[1].to_string())
        .filter(|g| g != "<NULL>")
        .or_else(|| re_temp().captures(saida).map(|c| normaliza_grupo(&c[1])));
    s.assinatura = re_assin().captures(saida).map(|c| c[1].to_string());
    s.digest = re_digest().captures(saida).map(|c| c[1].to_string());
    s.verificacao = re_verif().captures(saida).map(|c| c[1].trim().to_string());
    s.alpn = re_alpn().captures(saida).map(|c| c[1].to_string());
    let mut cadeia_texto = String::new();
    for (i, c) in re_cadeia().captures_iter(saida).enumerate() {
        cadeia_texto.push_str(&c[2]);
        cadeia_texto.push(' ');
        cadeia_texto.push_str(&c[3]);
        cadeia_texto.push(' ');
        if i == 0 {
            let emissor = &c[3];
            let o = re_o().captures(emissor).map(|m| m[1].trim().to_string());
            let cn = re_cn().captures(emissor).map(|m| m[1].trim().to_string());
            s.emissor = match (o, cn) {
                (Some(o), Some(cn)) if !cn.contains(&o) => Some(format!("{o} {cn}")),
                (_, Some(cn)) => Some(cn),
                (Some(o), None) => Some(o),
                _ => None,
            };
            if let Some(a) = c.get(4) {
                let (chave, sigalg) = analisa_pkey(a.as_str());
                s.chave = chave;
                s.sigalg = sigalg;
            }
            if let Some(v) = c.get(5) {
                s.nao_depois = v.as_str().split("NotAfter:").nth(1).map(|x| x.trim().to_string());
            }
        }
    }
    let baixo = cadeia_texto.to_lowercase();
    s.interceptado = CAS_INTERCEPTACAO.iter().any(|ca| baixo.contains(ca));
    if !s.ok {
        s.erro = re_erro_ssl()
            .captures(saida)
            .map(|c| c[1].trim().to_string())
            .or_else(|| {
                saida
                    .lines()
                    .find(|l| l.contains("errno") || l.contains("error") || l.contains("refused"))
                    .map(|l| l.chars().take(140).collect())
            })
            .or_else(|| Some("handshake não concluído".into()));
    }
    s
}

/// "PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption" | "PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256"
fn analisa_pkey(a: &str) -> (Option<String>, Option<String>) {
    let mut partes = a.splitn(2, "; sigalg:");
    let pkey = partes.next().unwrap_or("").trim().trim_start_matches("PKEY:").trim();
    let sigalg = partes.next().map(|s| s.trim().to_string());
    let chave = if pkey.starts_with("EC") {
        let curva = pkey.split('(').nth(1).unwrap_or("").trim_end_matches(')').trim();
        let nome = match curva {
            "prime256v1" | "secp256r1" => "P-256",
            "secp384r1" => "P-384",
            "secp521r1" => "P-521",
            o => o,
        };
        format!("EC {nome}")
    } else if pkey.starts_with("RSA") {
        let bits: String = pkey.chars().filter(|c| c.is_ascii_digit()).collect();
        format!("RSA {bits}")
    } else {
        let bits = pkey.split(',').next().unwrap_or(pkey);
        bits.trim().to_string()
    };
    (Some(chave).filter(|c| !c.is_empty()), sigalg)
}

fn hash_da_sigalg(sigalg: &str) -> Option<String> {
    let s = sigalg.to_lowercase();
    for (k, v) in [("sha512", "SHA512"), ("sha384", "SHA384"), ("sha256", "SHA256"), ("sha224", "SHA224"), ("sha1", "SHA1"), ("md5", "MD5")] {
        if s.contains(k) {
            return Some(v.into());
        }
    }
    if s.contains("pss") {
        return Some("RSASSA-PSS".into());
    }
    if s.contains("ed25519") || s.contains("ed448") {
        return Some("EdDSA (intrínseco)".into());
    }
    None
}

/// Separa a suíte em cifra simétrica e hash. TLS 1.3: TLS_AES_256_GCM_SHA384. TLS 1.2 (nomes OpenSSL):
/// ECDHE-RSA-AES128-GCM-SHA256, AES256-SHA, ECDHE-ECDSA-CHACHA20-POLY1305, DES-CBC3-SHA...
fn decompoe_suite(suite: &str) -> (Option<String>, Option<String>) {
    let u = suite.to_uppercase();
    let simetrica = if u.contains("CHACHA20") {
        Some("ChaCha20-Poly1305".to_string())
    } else if u.contains("DES-CBC3") || u.contains("3DES") {
        Some("3DES-CBC".into())
    } else if u.contains("RC4") {
        Some("RC4".into())
    } else {
        let alg = ["AES", "CAMELLIA", "ARIA"].into_iter().find(|a| u.contains(a));
        alg.map(|a| {
            let depois = u.split(a).nth(1).unwrap_or("");
            let depois = depois.trim_start_matches('_');
            let bits: String = depois.chars().take_while(|c| c.is_ascii_digit()).collect();
            let modo = if u.contains("GCM") {
                "GCM"
            } else if u.contains("CCM") {
                "CCM"
            } else {
                "CBC"
            };
            let nome = match a {
                "CAMELLIA" => "Camellia",
                "ARIA" => "ARIA",
                _ => "AES",
            };
            format!("{nome}-{bits}-{modo}")
        })
    };
    let hash = if u.ends_with("SHA384") {
        Some("SHA384")
    } else if u.ends_with("SHA256") || u.contains("CHACHA20") || (u.contains("GCM") && !u.ends_with("SHA384")) {
        Some("SHA256")
    } else if u.ends_with("SHA") || u.ends_with("SHA1") {
        Some("SHA1")
    } else if u.ends_with("MD5") {
        Some("MD5")
    } else {
        None
    };
    (simetrica, hash.map(String::from))
}

async fn sonda(ctx: &Ctx, host: &str, extra: &[&str]) -> Sonda {
    sonda_em(ctx, host, 443, extra).await
}

async fn sonda_em(ctx: &Ctx, host: &str, porta: u16, extra: &[&str]) -> Sonda {
    let _vez = ctx.sem.acquire().await.expect("semáforo");
    let mut cmd = Command::new(&ctx.openssl);
    cmd.arg("s_client")
        .arg("-connect")
        .arg(format!("{host}:{porta}"))
        .arg("-servername")
        .arg(host);
    if let Some(ca) = &ctx.cafile {
        cmd.arg("-CAfile").arg(ca);
    }
    cmd.args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let filho = match cmd.spawn() {
        Ok(f) => f,
        Err(e) => return Sonda { erro: Some(format!("não executou o openssl: {e}")), ..Default::default() },
    };
    match tokio::time::timeout(ctx.timeout, filho.wait_with_output()).await {
        Ok(Ok(o)) => {
            let mut texto = String::from_utf8_lossy(&o.stdout).into_owned();
            texto.push('\n');
            texto.push_str(&String::from_utf8_lossy(&o.stderr));
            analisa(&texto)
        }
        Ok(Err(e)) => Sonda { erro: Some(e.to_string()), ..Default::default() },
        Err(_) => Sonda { erro: Some("timeout".into()), ..Default::default() },
    }
}

async fn resolve(host: &str) -> Vec<String> {
    match tokio::time::timeout(Duration::from_secs(8), tokio::net::lookup_host(format!("{host}:443"))).await {
        Ok(Ok(it)) => {
            let ips: BTreeSet<String> = it.map(|a| a.ip().to_string()).collect();
            ips.into_iter().collect()
        }
        _ => vec![],
    }
}

// ---------------------------------------------------------------- HTTP

struct Http {
    sem_redirect: reqwest::Client,
    com_redirect: reqwest::Client,
}

impl Http {
    fn novo(t: Duration) -> Self {
        let base = || {
            reqwest::Client::builder()
                .user_agent(AGENTE)
                .timeout(t)
                .danger_accept_invalid_certs(true) // a validade do certificado é medida pelo openssl
        };
        Http {
            sem_redirect: base().redirect(reqwest::redirect::Policy::none()).build().unwrap(),
            com_redirect: base().redirect(reqwest::redirect::Policy::limited(8)).build().unwrap(),
        }
    }

    async fn verifica(&self, host: &str, https_ok: bool) -> (Site, HttpPassivo) {
        let mut site = Site::default();
        let mut cab = HttpPassivo::default();
        if let Ok(r) = self.sem_redirect.get(format!("http://{host}/")).send().await {
            let destino = r.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("");
            site.http_redireciona_https =
                Some(r.status().is_redirection() && destino.to_lowercase().starts_with("https://"));
            site.ok = true;
            site.http_status = Some(r.status().as_u16());
            site.url_final = Some(format!("http://{host}/"));
        }
        if https_ok {
            if let Ok(r) = self.com_redirect.get(format!("https://{host}/")).send().await {
                site.ok = true;
                site.http_status = Some(r.status().as_u16());
                site.url_final = Some(r.url().to_string());
                let h = r.headers();
                let texto = |k: &str| h.get(k).and_then(|v| v.to_str().ok()).map(|s| s.chars().take(200).collect::<String>());
                site.hsts = texto("strict-transport-security");
                cab.server = texto("server");
                cab.x_powered_by = texto("x-powered-by");
                cab.hsts = site.hsts.is_some();
                cab.csp = h.contains_key("content-security-policy");
                cab.x_frame_options = h.contains_key("x-frame-options");
                cab.x_content_type_options = h.contains_key("x-content-type-options");
                cab.referrer_policy = h.contains_key("referrer-policy");
            }
        }
        (site, cab)
    }
}

// ---------------------------------------------------------------- DNS passivo (MX, SPF, DMARC, CAA, NS, AAAA)

type Resolvedor = hickory_resolver::TokioAsyncResolver;

fn novo_resolvedor() -> Resolvedor {
    let mut opts = hickory_resolver::config::ResolverOpts::default();
    opts.timeout = Duration::from_secs(5);
    opts.attempts = 2;
    hickory_resolver::TokioAsyncResolver::tokio_from_system_conf().unwrap_or_else(|_| {
        hickory_resolver::TokioAsyncResolver::tokio(hickory_resolver::config::ResolverConfig::default(), opts)
    })
}

/// Sobe a árvore de nomes (a.b.c.com.br → b.c.com.br → c.com.br) até achar registros; para em 2 rótulos.
fn ancestrais(nome: &str) -> Vec<String> {
    // Não sobe até sufixos públicos (com.br, gov.br, es.gov.br...): o NS deles não é do domínio.
    const SUFIXOS: [&str; 12] = ["com.br", "gov.br", "es.gov.br", "org.br", "net.br", "edu.br", "ind.br",
        "adv.br", "med.br", "eng.br", "coop.br", "srv.br"];
    let rotulos: Vec<&str> = nome.trim_end_matches('.').split('.').collect();
    (0..rotulos.len().saturating_sub(1))
        .map(|i| rotulos[i..].join("."))
        .filter(|n| !SUFIXOS.contains(&n.as_str()))
        .collect()
}

fn sufixo(host: &str, n: usize) -> String {
    let r: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    r[r.len().saturating_sub(n)..].join(".")
}

fn classifica_email(mx: &[String], dominio: &str) -> Option<String> {
    let primeiro = mx.first()?.to_lowercase();
    let tabela = [
        ("google.com", "Google Workspace"), ("googlemail.com", "Google Workspace"),
        ("outlook.com", "Microsoft 365"), ("hostinger", "Hostinger"), ("locaweb", "Locaweb"),
        ("kinghost", "KingHost"), ("hostgator", "HostGator"), ("uolhost", "UOL Host"), ("uol.com.br", "UOL Host"),
        ("zoho", "Zoho"), ("titan.email", "Titan"), ("secureserver.net", "GoDaddy"), ("umbler", "Umbler"),
        ("skymail", "Skymail"), ("mailgun", "Mailgun"), ("amazonaws", "Amazon SES/WorkMail"),
    ];
    if let Some((_, p)) = tabela.iter().find(|(k, _)| primeiro.contains(k)) {
        return Some(p.to_string());
    }
    let base = dominio.trim_start_matches("www.");
    if primeiro.trim_end_matches('.').ends_with(base) {
        return Some("próprio".into());
    }
    Some(format!("outro: {}", sufixo(&primeiro, 3)))
}

fn classifica_dns(ns: &[String]) -> Option<String> {
    let primeiro = ns.first()?.to_lowercase();
    let tabela = [
        ("cloudflare", "Cloudflare"), ("awsdns", "AWS Route 53"), ("dns-parking", "Hostinger"),
        ("hostinger", "Hostinger"), ("dns.br", "Registro.br"), ("hostgator", "HostGator"), ("locaweb", "Locaweb"),
        ("azure-dns", "Azure DNS"), ("googledomains", "Google"), ("ns-cloud", "Google Cloud DNS"),
        ("kinghost", "KingHost"), ("domaincontrol", "GoDaddy"), ("uolhost", "UOL Host"), ("es.gov.br", "Governo do ES (PRODEST)"),
    ];
    tabela
        .iter()
        .find(|(k, _)| primeiro.contains(k))
        .map(|(_, p)| p.to_string())
        .or_else(|| Some(sufixo(&primeiro, 3)))
}

async fn dns_passivo(r: &Resolvedor, dominio: &str, host: &str) -> DnsPassivo {
    let base = dominio.trim_start_matches("www.").to_string();
    let mut d = DnsPassivo::default();
    let dmarc_nome = format!("_dmarc.{base}");
    let sts_nome = format!("_mta-sts.{base}");
    let rpt_nome = format!("_smtp._tls.{base}");
    let (mx, txt, dmarc, aaaa, sts, rpt) = tokio::join!(
        r.mx_lookup(base.as_str()),
        r.txt_lookup(base.as_str()),
        r.txt_lookup(dmarc_nome.as_str()),
        r.ipv6_lookup(host),
        r.txt_lookup(sts_nome.as_str()),
        r.txt_lookup(rpt_nome.as_str()),
    );
    let junta_txt = |t: &hickory_resolver::proto::rr::rdata::TXT| {
        t.txt_data().iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect::<String>()
    };
    if let Ok(t) = sts {
        d.mta_sts = t.iter().map(junta_txt).find(|s| s.to_lowercase().starts_with("v=stsv1"));
    }
    if let Ok(t) = rpt {
        d.tls_rpt = t
            .iter()
            .map(junta_txt)
            .find(|s| s.to_lowercase().starts_with("v=tlsrptv1"))
            .map(|s| s.split(';').next().unwrap_or("").to_string()); // sem o rua= (endereços)
    }
    // DNSSEC: um DS publicado para o domínio (a zona-pai aponta para a chave dele).
    if let Ok(ds) = r.lookup(base.as_str(), hickory_resolver::proto::rr::RecordType::DS).await {
        d.dnssec = ds.iter().next().is_some();
    }
    // DKIM: os seletores mais comuns (o seletor real não é público; isto é uma amostra, não prova de ausência).
    const SELETORES: [&str; 14] = ["google", "selector1", "selector2", "default", "dkim", "k1", "k2", "mail",
        "s1", "s2", "smtp", "zoho", "titan1", "hostingermail-a"];
    let consultas = SELETORES.iter().map(|s| {
        let nome = format!("{s}._domainkey.{base}");
        async move {
            let ok = match r.txt_lookup(nome.as_str()).await {
                Ok(t) => t.iter().map(junta_txt).any(|v| v.contains("p=") || v.to_lowercase().contains("v=dkim1")),
                Err(_) => false,
            };
            (s.to_string(), ok)
        }
    });
    d.dkim_seletores = join_all(consultas).await.into_iter().filter(|(_, ok)| *ok).map(|(s, _)| s).collect();
    if let Ok(mx) = mx {
        let mut v: Vec<(u16, String)> =
            mx.iter().map(|m| (m.preference(), m.exchange().to_utf8().trim_end_matches('.').to_string())).collect();
        v.sort();
        d.mx = v.into_iter().map(|(_, h)| h).collect();
    }
    d.provedor_email = classifica_email(&d.mx, &base);
    let junta = |t: &hickory_resolver::proto::rr::rdata::TXT| {
        t.txt_data().iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect::<String>()
    };
    if let Ok(txt) = txt {
        d.spf = txt.iter().map(junta).find(|s| s.to_lowercase().starts_with("v=spf1"));
    }
    d.spf_qualificador = d.spf.as_deref().and_then(qualificador_spf);
    if let Ok(t) = dmarc {
        d.dmarc = t.iter().map(junta).find(|s| s.to_lowercase().starts_with("v=dmarc1"));
        d.dmarc_politica = d.dmarc.as_deref().and_then(|s| {
            s.split(';').map(|p| p.trim()).find(|p| p.to_lowercase().starts_with("p=")).map(|p| p[2..].trim().to_lowercase())
        });
    }
    d.ipv6 = aaaa.map(|a| a.iter().next().is_some()).unwrap_or(false);
    // NS e CAA herdam dos ancestrais (o CAA segue a árvore, RFC 8659).
    for nome in ancestrais(host) {
        if d.ns.is_empty() {
            if let Ok(ns) = r.ns_lookup(nome.as_str()).await {
                d.ns = ns.iter().map(|n| n.0.to_utf8().trim_end_matches('.').to_string()).collect();
                d.ns.sort();
            }
        }
        if d.caa.is_empty() {
            if let Ok(caa) = r.lookup(nome.as_str(), hickory_resolver::proto::rr::RecordType::CAA).await {
                d.caa = caa.iter().map(|x| x.to_string()).collect();
            }
        }
        if !d.ns.is_empty() && !d.caa.is_empty() {
            break;
        }
    }
    d.provedor_dns = classifica_dns(&d.ns);
    d
}

/// "v=spf1 include:_spf.google.com ~all" → "~all"; sem mecanismo all, o padrão é neutro ("?all").
fn qualificador_spf(spf: &str) -> Option<String> {
    let ultimo = spf.split_whitespace().rev().find(|t| t.trim_start_matches(['-', '~', '?', '+']).eq_ignore_ascii_case("all"));
    Some(match ultimo {
        Some(t) if t.starts_with('-') => "-all".into(),
        Some(t) if t.starts_with('~') => "~all".into(),
        Some(t) if t.starts_with('?') => "?all".into(),
        Some(_) => "+all".into(), // "all" sem prefixo é "+all"
        None if spf.contains("redirect=") => return None,
        None => "?all".into(),
    })
}

// ---------------------------------------------------------------- TLS do e-mail (STARTTLS, porta 25)

/// Testa cada MX uma única vez: muitos domínios dividem o mesmo MX (Google, Locaweb...).
async fn email_tls(ctx: &Ctx, mx: &str) -> EmailTls {
    let mut e = EmailTls { mx: mx.to_string(), ..Default::default() };
    let base = ["-starttls", "smtp", "-groups", GRUPOS_ARTIGO];
    let so_pq = GRUPOS_PQ.join(":");
    let pq = ["-starttls", "smtp", "-tls1_3", "-groups", so_pq.as_str()];
    let (s, p) = tokio::join!(sonda_em(ctx, mx, 25, &base), sonda_em(ctx, mx, 25, &pq));
    if s.ok {
        e.starttls = Some(true);
        e.versao = s.protocolo.clone();
        e.cifra = s.cifra.clone();
        e.grupo_negociado = s.grupo.clone();
        e.pq_suporta = Some(p.ok);
        if s.interceptado {
            e.erro = Some("interceptado por proxy".into());
        }
    } else {
        let erro = s.erro.clone().unwrap_or_default();
        // O openssl avisa quando o servidor não anuncia STARTTLS no EHLO.
        if erro.to_lowercase().contains("starttls") {
            e.starttls = Some(false);
            e.pq_suporta = Some(false);
        }
        e.erro = Some(if erro == "timeout" || erro.contains("errno") || erro.contains("refused") {
            format!("porta 25 inacessível desta rede ({erro})")
        } else {
            erro
        });
    }
    e
}

// ---------------------------------------------------------------- um domínio inteiro

fn dias_ate(nao_depois: &str) -> (Option<String>, Option<i64>) {
    // "Jan 27 23:59:59 2027 GMT" (o dia pode vir com dois espaços)
    let limpo = nao_depois.split_whitespace().collect::<Vec<_>>().join(" ");
    let limpo = limpo.trim_end_matches(" GMT");
    match chrono::NaiveDateTime::parse_from_str(limpo, "%b %d %H:%M:%S %Y") {
        Ok(dt) => {
            let dias = (dt - chrono::Utc::now().naive_utc()).num_days();
            (Some(dt.format("%Y-%m-%d").to_string()), Some(dias))
        }
        Err(_) => (None, None),
    }
}

fn vazio(s: &str) -> Option<String> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

async fn escaneia(ctx: Arc<Ctx>, http: Arc<Http>, linha: Linha, sem_http: bool) -> Registro {
    let dominio = linha.dominio.trim().trim_end_matches('.').to_lowercase();
    let mut reg = Registro {
        dominio: dominio.clone(),
        host_testado: dominio.clone(),
        entidade: vazio(&linha.entidade),
        cnpj: vazio(&linha.cnpj),
        setor: vazio(&linha.setor).unwrap_or_else(|| "desconhecido".into()),
        categoria: vazio(&linha.categoria),
        cnae: vazio(&linha.cnae),
        fontes: linha.fontes.split('|').filter_map(vazio).collect(),
        ..Default::default()
    };

    // Candidatos: o próprio nome e, se não começar com www., o www. (fallback do artigo).
    let mut candidatos = vec![dominio.clone()];
    if !dominio.starts_with("www.") {
        candidatos.push(format!("www.{dominio}"));
    }

    let mut principal: Option<Sonda> = None;
    let mut ultimo_erro = None;
    let mut algum_dns = false;
    for host in &candidatos {
        let ips = resolve(host).await;
        if ips.is_empty() {
            continue;
        }
        if !algum_dns {
            reg.dns = Dns { ok: true, ips: ips.clone() };
            reg.host_testado = host.clone();
            algum_dns = true;
        }
        let s = sonda(&ctx, host, &["-groups", GRUPOS_ARTIGO]).await;
        if s.ok || s.interceptado {
            reg.dns = Dns { ok: true, ips };
            reg.host_testado = host.clone();
            principal = Some(s);
            break;
        }
        ultimo_erro = s.erro.clone();
    }

    if !algum_dns {
        reg.tls.status = "sem_dns".into();
        return reg;
    }
    let host = reg.host_testado.clone();
    reg.passivo.dns = dns_passivo(&ctx.dns, &dominio, &host).await;

    let Some(p) = principal else {
        if !sem_http {
            reg.site = http.verifica(&host, false).await.0;
        }
        reg.tls.status = if reg.site.ok { "sem_https".into() } else { "falha".into() };
        reg.tls.erro = ultimo_erro;
        return reg;
    };

    // Sondas complementares, todas em paralelo.
    let tls13 = ["-tls1_3", "-alpn", "h2,http/1.1"];
    let so_pq = ["-tls1_3", "-groups", &GRUPOS_PQ.join(":")].map(String::from);
    let so_pq_ref: Vec<&str> = so_pq.iter().map(|s| s.as_str()).collect();
    let tls10 = ["-tls1", "-cipher", "DEFAULT:@SECLEVEL=0"];
    let tls11 = ["-tls1_1", "-cipher", "DEFAULT:@SECLEVEL=0"];
    let (pq, v10, v11, v12, v13, site) = tokio::join!(
        sonda(&ctx, &host, &so_pq_ref),
        sonda(&ctx, &host, &tls10),
        sonda(&ctx, &host, &tls11),
        sonda(&ctx, &host, &["-tls1_2"]),
        sonda(&ctx, &host, &tls13),
        async {
            if sem_http {
                (Site::default(), HttpPassivo::default())
            } else {
                http.verifica(&host, true).await
            }
        }
    );
    let (site, mut cab_http) = site;
    cab_http.alpn = v13.alpn.clone();
    reg.site = site;
    reg.passivo.http = cab_http;

    let mut aceitos = vec![];
    if pq.ok {
        let individuais = join_all(GRUPOS_PQ.iter().map(|g| {
            let ctx = ctx.clone();
            let host = host.clone();
            async move { (g.to_string(), sonda(&ctx, &host, &["-tls1_3", "-groups", g]).await.ok) }
        }))
        .await;
        aceitos = individuais.into_iter().filter(|(_, ok)| *ok).map(|(g, _)| g).collect();
    }

    let mut versoes = vec![];
    for (nome, s) in [("TLSv1", &v10), ("TLSv1.1", &v11), ("TLSv1.2", &v12), ("TLSv1.3", &v13)] {
        if s.ok {
            versoes.push(nome.to_string());
        }
    }

    let (simetrica, hash) = p.cifra.as_deref().map(decompoe_suite).unwrap_or((None, None));
    let (valido_ate, dias) = p.nao_depois.as_deref().map(dias_ate).unwrap_or((None, None));
    let interceptado = p.interceptado || pq.interceptado || v13.interceptado;

    reg.tls = Tls {
        status: if interceptado { "interceptado".into() } else { "ok".into() },
        erro: None,
        pq: Pq {
            // Se v1.3 não existe, não há como negociar ML-KEM: suporte = falso.
            suporta: Some(pq.ok),
            grupo_negociado: p.grupo.clone(),
            grupos_pq_aceitos: aceitos,
        },
        versao: p.protocolo.clone(),
        versoes_aceitas: versoes,
        cifra: p.cifra.clone(),
        cifra_simetrica: simetrica,
        hash,
        cifra_tls12: v12.cifra.clone(),
        assinatura_handshake: p.assinatura.clone().or_else(|| p.digest.clone()),
        certificado: Some(Certificado {
            emissor: p.emissor.clone(),
            chave: p.chave.clone(),
            hash_assinatura: p.sigalg.as_deref().and_then(hash_da_sigalg),
            assinatura: p.sigalg.clone(),
            valido_ate,
            dias_restantes: dias,
            verificacao: p.verificacao.clone(),
        }),
    };
    reg
}

// ---------------------------------------------------------------- ASN em lote (ip-api.com, até 100 IPs por pedido)

async fn consulta_asn(ips: Vec<String>) -> BTreeMap<String, Hospedagem> {
    let mut mapa = BTreeMap::new();
    let cliente = reqwest::Client::builder().user_agent(AGENTE).timeout(Duration::from_secs(30)).build().unwrap();
    for lote in ips.chunks(100) {
        let r = cliente
            .post("http://ip-api.com/batch?fields=status,query,as,org,isp,countryCode")
            .json(&lote)
            .send()
            .await;
        let Ok(r) = r else { continue };
        let Ok(v) = r.json::<Vec<serde_json::Value>>().await else { continue };
        for item in v {
            let ip = item["query"].as_str().unwrap_or("").to_string();
            let asn = item["as"].as_str().and_then(|s| s.split_whitespace().next()).map(String::from);
            let org = item["org"].as_str().filter(|s| !s.is_empty()).or(item["isp"].as_str()).map(String::from);
            let pais = item["countryCode"].as_str().map(String::from);
            mapa.insert(ip, Hospedagem { asn, org, pais });
        }
        tokio::time::sleep(Duration::from_secs(4)).await; // limite gratuito: 15 lotes/minuto
    }
    mapa
}

// ---------------------------------------------------------------- main

fn acha_openssl(arg: Option<String>) -> String {
    if let Some(a) = arg.or_else(|| std::env::var("OPENSSL").ok()) {
        return a;
    }
    let git = r"C:\Program Files\Git\usr\bin\openssl.exe";
    if cfg!(windows) && std::path::Path::new(git).exists() {
        return git.into();
    }
    "openssl".into()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let a = Args::parse();
    let inicio = Instant::now();
    let openssl = acha_openssl(a.openssl.clone());
    let versao = std::process::Command::new(&openssl).arg("version").output()?;
    let versao = String::from_utf8_lossy(&versao.stdout).trim().to_string();
    let num: Vec<u32> = re(r"OpenSSL (\d+)\.(\d+)")
        .captures(&versao)
        .map(|c| vec![c[1].parse().unwrap_or(0), c[2].parse().unwrap_or(0)])
        .unwrap_or_default();
    if num.len() < 2 || (num[0], num[1]) < (3, 5) {
        return Err(format!("preciso de OpenSSL 3.5+ com ML-KEM (achei: {versao:?} em {openssl})").into());
    }
    eprintln!("OpenSSL: {versao} ({openssl})");

    let ctx = Arc::new(Ctx {
        openssl,
        cafile: a.cafile.clone(),
        timeout: Duration::from_secs(a.timeout),
        sem: Semaphore::new(a.openssl_paralelos),
        dns: novo_resolvedor(),
    });
    let http = Arc::new(Http::novo(Duration::from_secs(a.timeout)));

    // Canário: um servidor que certamente aceita X25519MLKEM768. Se a sonda só-PQ falhar ou a cadeia for de
    // um proxy, a rede está interceptando o TLS e os resultados não valem.
    let can = sonda(&ctx, CANARIO_PQ, &["-tls1_3", "-groups", "X25519MLKEM768"]).await;
    let can_base = sonda(&ctx, CANARIO_PQ, &["-groups", GRUPOS_ARTIGO]).await;
    let interceptado_rede = can_base.interceptado || can.interceptado || (can_base.ok && !can.ok);
    let canario = format!(
        "{CANARIO_PQ}: só-PQ {} | cadeia de proxy {}",
        if can.ok { "aceito" } else { "recusado" },
        if can_base.interceptado { "SIM" } else { "não" }
    );
    eprintln!("Canário: {canario}");
    if interceptado_rede {
        eprintln!(
            "\n!!! ATENÇÃO: há um proxy interceptando o TLS nesta rede. Os grupos e certificados medidos serão os\n\
             !!! do proxy, não os dos servidores. Rode de uma rede sem inspeção TLS para resultados válidos.\n"
        );
        if a.exigir_rede_limpa {
            return Err("rede interceptada (--exigir-rede-limpa)".into());
        }
    }

    let mut leitor = csv::Reader::from_path(&a.entrada)?;
    let mut linhas: Vec<Linha> = leitor.deserialize().collect::<Result<_, _>>()?;
    linhas.retain(|l| !l.dominio.trim().is_empty());
    let mut vistos = BTreeSet::new();
    linhas.retain(|l| vistos.insert(l.dominio.trim().to_lowercase()));
    if let Some(n) = a.limite {
        linhas.truncate(n);
    }
    let total = linhas.len();
    eprintln!("{total} domínios; {} em paralelo, até {} processos openssl", a.hosts_paralelos, a.openssl_paralelos);

    let feitos = Arc::new(AtomicUsize::new(0));
    let vagas = Arc::new(Semaphore::new(a.hosts_paralelos));
    let tarefas = linhas.into_iter().map(|l| {
        let (ctx, http, feitos, vagas) = (ctx.clone(), http.clone(), feitos.clone(), vagas.clone());
        let sem_http = a.sem_http;
        tokio::spawn(async move {
            let _vaga = vagas.acquire_owned().await.expect("semáforo");
            let r = escaneia(ctx, http, l, sem_http).await;
            let n = feitos.fetch_add(1, Ordering::SeqCst) + 1;
            let pq = match r.tls.pq.suporta {
                Some(true) => "PQ: SIM",
                Some(false) => "PQ: não",
                None => "PQ: ?",
            };
            eprintln!(
                "[{n:>4}/{total}] {:<45} {:<12} {:<8} {:<20} {pq}",
                r.host_testado,
                r.tls.status,
                r.tls.versao.as_deref().unwrap_or("-"),
                r.tls.pq.grupo_negociado.as_deref().unwrap_or("-"),
            );
            r
        })
    });
    let mut registros: Vec<Registro> = join_all(tarefas).await.into_iter().filter_map(Result::ok).collect();

    if !a.sem_email {
        // Dois MX de maior prioridade por domínio; cada MX é testado uma vez só.
        let mxs: BTreeSet<String> = registros.iter().flat_map(|r| r.passivo.dns.mx.iter().take(2).cloned()).collect();
        eprintln!("Testando STARTTLS em {} servidores de e-mail (porta 25)...", mxs.len());
        let resultados = join_all(mxs.into_iter().map(|mx| {
            let ctx = ctx.clone();
            async move { (mx.clone(), email_tls(&ctx, &mx).await) }
        }))
        .await;
        let mapa: BTreeMap<String, EmailTls> = resultados.into_iter().collect();
        let bloqueada = !mapa.is_empty()
            && mapa.values().all(|e| e.erro.as_deref().is_some_and(|x| x.starts_with("porta 25 inacessível")));
        if bloqueada {
            eprintln!("!!! A porta 25 parece bloqueada nesta rede: o TLS do e-mail ficará indeterminado.");
        }
        for r in registros.iter_mut() {
            r.passivo.email_tls = r.passivo.dns.mx.iter().take(2).filter_map(|m| mapa.get(m).cloned()).collect();
        }
    }

    if !a.sem_asn {
        let ips: BTreeSet<String> = registros.iter().flat_map(|r| r.dns.ips.iter().cloned()).collect();
        eprintln!("Consultando ASN de {} IPs...", ips.len());
        let mapa = consulta_asn(ips.into_iter().collect()).await;
        for r in registros.iter_mut() {
            if let Some(h) = r.dns.ips.iter().find_map(|ip| mapa.get(ip)) {
                r.hospedagem = h.clone();
            }
        }
    }
    registros.sort_by(|x, y| (&x.setor, &x.dominio).cmp(&(&y.setor, &y.dominio)));

    let algum_interceptado = registros.iter().any(|r| r.tls.status == "interceptado");
    let res = Resultado {
        gerado_em: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        municipio: "São Gabriel da Palha - ES".into(),
        ponto_de_medicao: Ponto {
            descricao: a.ponto.clone(),
            openssl: versao,
            interceptacao_detectada: interceptado_rede || algum_interceptado,
            canario,
        },
        metodologia: "Sonda 'artigo' (Ccana & Scheid, ERRC 2026): cliente oferece ML-KEM puros, híbridos e depois \
            clássicos; registra o grupo negociado. Sonda 'suporte': TLS 1.3 oferecendo só grupos PQ/híbridos; \
            se o servidor completa o handshake, suporta PQ. Versões testadas uma a uma (TLS 1.0 e 1.1 com \
            SECLEVEL=0). Fallback para www. e para HTTP na porta 80, como no artigo. OpenSSL 3.5+."
            .into(),
        duracao_segundos: inicio.elapsed().as_secs_f64(),
        dominios: registros,
    };

    let json = serde_json::to_string_pretty(&res)?;
    if let Some(p) = a.saida.parent() {
        std::fs::create_dir_all(p)?;
    }
    std::fs::write(&a.saida, &json)?;
    if let Some(p) = &a.publicar {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(p, &json)?;
    }

    // Resumo no terminal
    let ok: Vec<&Registro> = res.dominios.iter().filter(|r| r.tls.status == "ok").collect();
    let pq = ok.iter().filter(|r| r.tls.pq.suporta == Some(true)).count();
    let neg = ok
        .iter()
        .filter(|r| r.tls.pq.grupo_negociado.as_deref().is_some_and(|g| g.contains("MLKEM")))
        .count();
    eprintln!("\n== Resumo ({:.1}s) ==", res.duracao_segundos);
    eprintln!("domínios: {} | HTTPS ok: {} | interceptados: {}", res.dominios.len(), ok.len(),
        res.dominios.iter().filter(|r| r.tls.status == "interceptado").count());
    if !ok.is_empty() {
        eprintln!(
            "suportam PQ: {pq} ({:.1}%) | negociaram PQ: {neg} ({:.1}%)",
            100.0 * pq as f64 / ok.len() as f64,
            100.0 * neg as f64 / ok.len() as f64
        );
    }
    eprintln!("gravado em {}", a.saida.display());
    Ok(())
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn suites() {
        assert_eq!(decompoe_suite("TLS_AES_256_GCM_SHA384"), (Some("AES-256-GCM".into()), Some("SHA384".into())));
        assert_eq!(decompoe_suite("TLS_CHACHA20_POLY1305_SHA256"), (Some("ChaCha20-Poly1305".into()), Some("SHA256".into())));
        assert_eq!(decompoe_suite("ECDHE-RSA-AES128-GCM-SHA256"), (Some("AES-128-GCM".into()), Some("SHA256".into())));
        assert_eq!(decompoe_suite("AES256-SHA"), (Some("AES-256-CBC".into()), Some("SHA1".into())));
        assert_eq!(decompoe_suite("DES-CBC3-SHA"), (Some("3DES-CBC".into()), Some("SHA1".into())));
    }

    #[test]
    fn pkey() {
        assert_eq!(analisa_pkey("PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256"),
            (Some("EC P-256".into()), Some("ecdsa-with-SHA256".into())));
        assert_eq!(analisa_pkey("PKEY: RSA, 2048 (bit); sigalg: sha256WithRSAEncryption"),
            (Some("RSA 2048".into()), Some("sha256WithRSAEncryption".into())));
    }

    #[test]
    fn spf() {
        assert_eq!(qualificador_spf("v=spf1 include:_spf.google.com ~all").as_deref(), Some("~all"));
        assert_eq!(qualificador_spf("v=spf1 a mx -all").as_deref(), Some("-all"));
        assert_eq!(qualificador_spf("v=spf1 a mx all").as_deref(), Some("+all"));
        assert_eq!(qualificador_spf("v=spf1 +all").as_deref(), Some("+all"));
        assert_eq!(qualificador_spf("v=spf1 redirect=_spf.x.com"), None);
    }

    #[test]
    fn grupos() {
        assert_eq!(normaliza_grupo("X25519, 253 bits"), "X25519");
        assert_eq!(normaliza_grupo("ECDH, prime256v1, 256 bits"), "secp256r1");
    }

    #[test]
    fn saida_openssl() {
        let t = "depth=2 emailAddress=certadmin@netskope.com, CN=caadmin.netskope.com\n---\nCertificate chain\n 0 s:CN=github.com\n   i:C=GB, O=Sectigo Limited, CN=Sectigo Public Server Authentication CA DV E36\n   a:PKEY: EC, (prime256v1); sigalg: ecdsa-with-SHA256\n   v:NotBefore: Oct 30 00:00:00 2026 GMT; NotAfter: Jan 27 23:59:59 2027 GMT\n---\nPeer signing digest: SHA256\nPeer signature type: ecdsa_secp256r1_sha256\nNegotiated TLS1.3 group: X25519MLKEM768\nVerification: OK\n---\nNew, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256\n";
        let s = analisa(t);
        assert!(s.ok);
        assert_eq!(s.grupo.as_deref(), Some("X25519MLKEM768"));
        assert_eq!(s.protocolo.as_deref(), Some("TLSv1.3"));
        assert_eq!(s.chave.as_deref(), Some("EC P-256"));
        assert_eq!(s.emissor.as_deref(), Some("Sectigo Limited Sectigo Public Server Authentication CA DV E36"));
        assert_eq!(s.nao_depois.as_deref(), Some("Jan 27 23:59:59 2027 GMT"));
        assert!(!s.interceptado); // o "depth=" não faz parte da cadeia analisada
        let falha = analisa("error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:918:\nNew, (NONE), Cipher is (NONE)\n");
        assert!(!falha.ok);
        assert_eq!(falha.erro.as_deref(), Some("ssl/tls alert handshake failure"));
    }
}

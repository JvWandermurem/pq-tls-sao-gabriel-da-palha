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
    erro: Option<String>,
}

struct Ctx {
    openssl: String,
    cafile: Option<String>,
    timeout: Duration,
    sem: Semaphore,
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
    let _vez = ctx.sem.acquire().await.expect("semáforo");
    let mut cmd = Command::new(&ctx.openssl);
    cmd.arg("s_client")
        .arg("-connect")
        .arg(format!("{host}:443"))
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

    async fn verifica(&self, host: &str, https_ok: bool) -> Site {
        let mut site = Site::default();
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
                site.hsts = r
                    .headers()
                    .get("strict-transport-security")
                    .and_then(|v| v.to_str().ok())
                    .map(String::from);
            }
        }
        site
    }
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

    let Some(p) = principal else {
        if !sem_http {
            reg.site = http.verifica(&host, false).await;
        }
        reg.tls.status = if reg.site.ok { "sem_https".into() } else { "falha".into() };
        reg.tls.erro = ultimo_erro;
        return reg;
    };

    // Sondas complementares, todas em paralelo.
    let tls13 = ["-tls1_3"];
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
                Site::default()
            } else {
                http.verifica(&host, true).await
            }
        }
    );
    reg.site = site;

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

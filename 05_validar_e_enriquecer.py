"""Passo 5: confere se cada domínio é mesmo do município e enriquece o resultado do pqscan com fontes públicas.

Posição no pipeline: 01 (CNPJ) -> 02 (domínios) -> 03 (geocodificação) -> pqscan -> 05 (este) -> 04 (montagem).
Lê dados/resultados_scan.json e grava dados/resultados_scan_enriquecido.json (o mesmo JSON, com duas chaves
novas por domínio: `validacao` e `enriquecimento`). O passo 4 prefere o arquivo enriquecido quando ele existe.

PARTE 1: VALIDAÇÃO. "Achei o domínio no CNPJ" não prova que o site é da empresa: muita empresa cadastra o e-mail
do contador, e o provedor ou o fornecedor de sistema aparecem no lugar do dono. Cada domínio junta evidências
com peso (positivo = é do município/da organização atribuída; negativo = é de outra pessoa) e ganha um status.

  tipo                      peso  quando
  rdap_titular_cnpj          +60  titular no Registro.br (RDAP) é PJ com a mesma raiz de CNPJ (8 dígitos) do domínio
                             +50  domínio sem CNPJ de referência e o titular é estabelecimento do município
                             -30  titular é OUTRA empresa do município (agência, contador local) ou, sem referência,
                                  PJ de fora do município (só com a base completa do passo 1)
                             -60  titular é outra PJ, de fora do município: o domínio é de outra pessoa
                             -10  titular pessoa física (nome e CPF nunca são gravados)
                               0  zona delegada (.es.gov.br: o RDAP só mostra o gestor da zona), titular fornecedor de
                                  plataforma (esperado) ou titular desconhecido (.com, .co...: registro "thin")
  pagina_cita_cnpj           +50  página inicial (ou contato/sobre) cita o CNPJ do domínio (raiz, dígitos verificados)
                             +40  cita CNPJ de estabelecimento do município (domínio sem CNPJ de referência)
                             -10  só cita CNPJ(s) que não são do domínio (desenvolvedor do site? matriz?)
  pagina_cita_municipio      +20  página cita "São Gabriel da Palha" ou CEP 2978x-xxx
  pagina_cita_nome           +15  página cita a razão social/nome fantasia/entidade (palavras distintivas)
  link_portal_oficial        +45  domínio linkado em saogabriel.es.gov.br ou camarasgp.es.gov.br (fontes portal_*)
  dominio_oficial_gov        +60  .es.gov.br/.es.leg.br com o nome do município (só órgão público registra .gov.br)
                             +30  .gov.br de consórcio intermunicipal de que o município participa
                             +10  outro .gov.br (prova que é público, não que é do município)
  semente_curada             +20  está em sementes.csv (lista conferida à mão)
  osm_no_municipio           +15  ponto do OpenStreetMap dentro do limite do município com esse site
  nome_dominio_municipio     +10  o nome do host traz 'saogabriel', 'sgp'... (fraco: qualquer um pode registrar)
  email_cnpj                 +10  domínio do e-mail cadastrado no CNPJ (fraco: pode ser contador, provedor, fornecedor)
  redireciona_outro_dominio  -10  a página inicial redireciona para outro domínio registrável
  dominio_compartilhado      -40  e-mail em 3+ raízes de CNPJ (escritório contábil/fornecedor): não serve para atribuir
                                  o domínio às empresas clientes;  0 quando o domínio foi atribuído ao próprio dono
  fornecedor_compartilhado     0  host de plataforma de fornecedor (E&L, Portal TP, RG System...): o TLS medido é o do
                                  fornecedor, não o do órgão; o status fica no máximo "provavel"

Evidência forte = |peso| >= 40. Regras do status (pontuação = soma dos pesos):
  descartado      evidência forte negativa, nenhuma forte positiva e pontuação <= -20
  confirmado      ao menos uma forte positiva independente (RDAP, CNPJ na página, portal oficial, .gov.br do
                  município), nenhuma forte negativa, pontuação >= 50 e não é plataforma de fornecedor
  provavel        pontuação >= 30 sem evidência forte; forte positiva com pontuação < 50; conflito entre fortes
                  positiva e negativa; ou plataforma de fornecedor com algum vínculo positivo
  nao_confirmado  o resto (por exemplo, só o e-mail do CNPJ)

PARTE 2: ENRIQUECIMENTO (cada bloco é independente: falhou -> null e um item em `erros`)
  ct          Certificate Transparency (crt.sh, consulta exata + %.dominio, prazo total por consulta e orçamento global)
  pagina      UM GET na página inicial, como um navegador, + /.well-known/security.txt: título, CMS e versão,
              bibliotecas JS/CSS com versão, rastreadores, cookies, conteúdo misto, política de privacidade, banner
  rdap        datas de criação/expiração, status e tipo de titular (sem nomes nem documentos)
  internetdb  portas, contagem de CVEs e tags do Shodan InternetDB por IP. São VARREDURAS PASSADAS DO SHODAN, não
              nossas. A lista de CVEs só vai para dados/internetdb_privado.json (dados/ está no .gitignore)
  reputacao   listas públicas sem chave: OpenPhish (feed comunitário) e Phishing Army; URLhaus só com
              ABUSECH_AUTH_KEY no ambiente (desde out/2026 a abuse.ch exige Auth-Key até para os arquivos)
  wayback     Wayback Machine (CDX): primeiro e último registro da página inicial e dias com captura

"Desatualizada" (bibliotecas e CMS) segue a tabela MINIMO_SEGURO abaixo: versão mínima sem CVE conhecida de XSS/
injeção ou linha ainda com suporte. É um indicador, não uma auditoria.

Toda resposta externa fica em dados/cache_enriquecimento/ (rodar de novo é barato; --renovar ignora o cache).
Educação: um pedido por vez em cada host, com pausa (--atraso) entre eles; UA "pesquisa-academica-pq-tls/0.1".

Uso:
  python 05_validar_e_enriquecer.py
  python 05_validar_e_enriquecer.py --scan dados/resultados_scan_teste.json --saida /tmp/enriq.json --sem-ct
  python 05_validar_e_enriquecer.py --limite 5 --sem-wayback --sem-internetdb
"""
import argparse, csv, glob, hashlib, importlib.util, json, os, re, sys, threading, time
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import date, datetime, timezone
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup
try:
    import truststore; truststore.inject_into_ssl()      # usa o repositório de certificados do sistema
except ImportError:
    pass
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)   # só a releitura de página com certificado inválido

AQUI = os.path.dirname(os.path.abspath(__file__))
DADOS = os.path.join(AQUI, 'dados')
CACHE = os.path.join(DADOS, 'cache_enriquecimento')
UA = 'pesquisa-academica-pq-tls/0.1'

# Reaproveita do passo 2 o domínio registrável, os provedores de e-mail gratuitos, os fornecedores e os tokens
# do município (o nome do arquivo começa com dígito, então o import é pelo caminho).
_spec = importlib.util.spec_from_file_location('descobrir', os.path.join(AQUI, '02_descobrir_dominios.py'))
D2 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(D2)
registravel, sem_acento, tem_token, email_gratuito, host_de = (D2.registravel, D2.sem_acento, D2.tem_token,
                                                              D2.email_gratuito, D2.host_de)

# ---------------------------------------------------------------- pesos da validação (ver tabela no topo)
P_RDAP_CONFERE, P_RDAP_TITULAR_LOCAL, P_RDAP_OUTRO_LOCAL, P_RDAP_OUTRO, P_RDAP_PF = 60, 50, -30, -60, -10
P_PAG_CNPJ, P_PAG_CNPJ_LOCAL, P_PAG_OUTRO_CNPJ = 50, 40, -10
P_PAG_MUNICIPIO, P_PAG_NOME = 20, 15
P_PORTAL = 45
P_GOV_MUNICIPIO, P_GOV_CONSORCIO, P_GOV_OUTRO = 60, 30, 10
P_SEMENTE, P_OSM, P_NOME_DOMINIO, P_EMAIL = 20, 15, 10, 10
P_REDIRECIONA, P_COMPARTILHADO = -10, -40
FORTE = 40
MINIMO_COMPARTILHADO = 3                                  # o mesmo --minimo-contabil do passo 2

# ---------------------------------------------------------------- versões mínimas "não desatualizadas"
# Biblioteca/CMS -> [(maior versão da linha, mínimo seguro)]; None = qualquer versão daquela linha está desatualizada.
MINIMO_SEGURO = {
    'jQuery': [(None, (3, 5, 0))],                         # CVE-2020-11022/11023 (XSS em htmlPrefilter)
    'jQuery UI': [(None, (1, 13, 2))],                     # CVE-2021-41182/41183/41184, CVE-2022-31160
    'Bootstrap': [(2, None), (3, (3, 4, 1)), (4, (4, 3, 1))],   # CVE-2019-8331 (XSS em tooltip/popover)
    'AngularJS': [(1, None)],                              # AngularJS 1.x sem suporte desde dez/2021
    'Moment.js': [(None, (2, 29, 4))],                     # CVE-2022-31129 (ReDoS)
    'Lodash': [(None, (4, 17, 21))],                       # CVE-2021-23337 (injeção de comando em template)
    'Vue.js': [(2, None)],                                 # Vue 2 sem suporte desde dez/2023
    'WordPress': [(None, (6, 0, 0))],                      # linha 5.x ou anterior
    'Joomla': [(None, (5, 0, 0))],                         # Joomla 4 sem correções de segurança desde out/2025
    'Drupal': [(None, (10, 0, 0))],                        # Drupal 7 (jan/2025), 8 e 9 sem suporte
}

VER = r'(\d+\.\d+(?:\.\d+)?)'
# (nome, regex no caminho do arquivo com versão opcional, regexes de versão na URL inteira)
BIBLIOTECAS = [
    ('jQuery UI', r'(?:^|/)jquery-ui(?:[.-]' + VER + r')?(?:\.custom)?(?:\.min)?\.(?:js|css)$',
     [r'/jqueryui/' + VER + '/', r'jquery-ui@' + VER, r'/jquery-ui-' + VER + '/']),
    ('jQuery Migrate', r'(?:^|/)jquery-migrate(?:-' + VER + r')?(?:\.min)?\.js$', [r'jquery-migrate@' + VER]),
    ('jQuery', r'(?:^|/)jquery(?:-' + VER + r')?(?:\.slim)?(?:\.min)?\.js$', [r'/jquery/' + VER + '/', r'jquery@' + VER]),
    ('Bootstrap', r'(?:^|/)bootstrap(?:-' + VER + r')?(?:\.bundle)?(?:\.min)?\.(?:js|css)$',
     [r'/bootstrap/' + VER + '/', r'bootstrap@' + VER, r'/twitter-bootstrap/' + VER + '/']),
    ('AngularJS', r'(?:^|/)angular(?:\.min)?\.js$', [r'/angular\.js/' + VER + '/', r'angular@' + VER,
                                                    r'/angularjs/' + VER + '/']),
    ('Moment.js', r'(?:^|/)moment(?:-with-locales)?(?:\.min)?\.js$', [r'/moment\.js/' + VER + '/', r'moment@' + VER]),
    ('Lodash', r'(?:^|/)lodash(?:\.min)?\.js$', [r'/lodash\.js/' + VER + '/', r'lodash@' + VER]),
    ('Vue.js', r'(?:^|/)vue(?:\.global)?(?:\.runtime)?(?:\.prod)?(?:\.min)?\.js$', [r'vue@' + VER, r'/vue/' + VER + '/']),
]
BIBLIOTECAS = [(n, re.compile(a, re.I), [re.compile(x, re.I) for x in v]) for n, a, v in BIBLIOTECAS]

# meta generator -> CMS (a ordem importa: Elementor e afins aparecem junto do WordPress)
GERADORES = [('WordPress', r'wordpress\s*' + VER + '?'), ('Joomla', r'joomla!?(?:\s*' + VER + ')?'),
             ('Drupal', r'drupal\s*(\d+(?:\.\d+)*)?'), ('Wix', r'wix\.com()'), ('Squarespace', r'squarespace()'),
             ('Webflow', r'webflow()'), ('Blogger', r'blogger()'), ('Ghost', r'ghost\s*' + VER + '?'),
             ('TYPO3', r'typo3\s*' + VER + '?'), ('Plone', r'plone()'), ('Orchard', r'orchard()'),
             ('Liferay', r'liferay()'), ('Shopify', r'shopify()'), ('Nuvemshop', r'(?:nuvemshop|tiendanube)()'),
             ('Weebly', r'weebly()'), ('Site123', r'site123()')]
# assinaturas no HTML quando não há meta generator
ASSINATURAS_CMS = [('WordPress', r'/wp-content/|/wp-includes/'), ('Joomla', r'/media/jui/|/media/system/js/|com_content'),
                   ('Drupal', r'drupal-settings-json|/sites/default/files/|drupal\.settings'),
                   ('Wix', r'static\.wixstatic\.com|wix-code'), ('Shopify', r'cdn\.shopify\.com'),
                   ('Squarespace', r'static1\.squarespace\.com'), ('Nuvemshop', r'nuvemshop|d26lpennugtm8s\.cloudfront'),
                   ('Loja Integrada', r'lojaintegrada'), ('VTEX', r'vteximg\.com\.br|vtexassets'),
                   ('Webflow', r'assets\.website-files\.com'), ('Blogger', r'blogger\.com/static|\.blogspot\.')]

RASTREADORES = [
    ('Google Analytics', r'google-analytics\.com/(?:analytics|ga|urchin)\.js|googletagmanager\.com/gtag/js\?id=(?:G|UA)-'
                         r'|gtag\(\s*[\'"]config[\'"]\s*,\s*[\'"](?:G|UA)-'),
    ('Google Tag Manager', r'googletagmanager\.com/(?:gtm\.js|ns\.html)|[\'"=]GTM-[A-Z0-9]{4,}'),
    ('Google Ads', r'googleadservices\.com|googletagmanager\.com/gtag/js\?id=AW-|[\'"]AW-\d{6,}'),
    ('Google AdSense', r'pagead2\.googlesyndication\.com'),
    ('DoubleClick', r'doubleclick\.net'),
    ('Meta Pixel', r'connect\.facebook\.net/[^"\']*/fbevents\.js|facebook\.com/tr\?|fbq\(\s*[\'"]init'),
    ('Hotjar', r'static\.hotjar\.com|hotjar\.com/c/hotjar'),
    ('Microsoft Clarity', r'clarity\.ms/tag'),
    ('TikTok Pixel', r'analytics\.tiktok\.com'),
    ('LinkedIn Insight', r'snap\.licdn\.com'),
    ('Pinterest Tag', r's\.pinimg\.com/ct/'),
    ('X/Twitter Pixel', r'static\.ads-twitter\.com'),
    ('Yandex Metrica', r'mc\.yandex\.ru'),
    ('RD Station', r'rdstation|d335luupugsy2\.cloudfront\.net'),
    ('HubSpot', r'js\.hs-scripts\.com|js\.hs-analytics\.net'),
]
RASTREADORES = [(n, re.compile(p, re.I)) for n, p in RASTREADORES]

CMPS = re.compile(r'cookiebot|cookielaw\.org|onetrust|cookieyes|complianz|cookie-notice|cookie-law-info|borlabs|iubenda|'
                  r'usercentrics|goadopt|termly|osano|cookieconsent|cookie-consent|klaro|tarteaucitron|lgpd-cookie|'
                  r'privacytools\.com\.br|cookie-banner|cookiebanner|gdpr-cookie')
FRASES_COOKIES = re.compile(r'(utilizamos|usamos|este site (utiliza|usa)|nosso site (utiliza|usa)) cookies|'
                            r'aceit(ar|o|e) (os |todos os )?cookies|politica de cookies|consentimento de cookies|'
                            r'we use cookies|accept (all )?cookies')
PRIVACIDADE = re.compile(r'privacidade|privacy|lgpd|protecao[ -]de[ -]dados|dados pessoais')

ESTRUTURA_CNPJ = re.compile(r'(?<![\d.])(\d{2}\.\d{3}\.\d{3}\s?/\s?\d{4}\s?-\s?\d{2})(?!\d)')
CNPJ_SOLTO = re.compile(r'cnpj\D{0,12}(\d{14})(?!\d)')
MUNICIPIO_RE = re.compile(r's(ao|\.)\s*gabriel\s+da\s+palha')
CEP_RE = re.compile(r'(?<!\d)2978\d[-.\s]?\d{3}(?!\d)')
PALAVRAS_GENERICAS = set('''ltda eireli epp comercio servicos industria empresa brasil gabriel palha sao municipal
municipio unidade filial matriz geral sociedade limitada simples nacional'''.split())

LISTAS_REPUTACAO = {   # nome -> (url, tipo de linha)
    'OpenPhish': ('https://openphish.com/feed.txt', 'url'),
    'Phishing Army': ('https://phishing.army/download/phishing_army_blocklist.txt', 'dominio'),
}
NOTA_INTERNETDB = ('Portas, CVEs e tags vêm do Shodan InternetDB: varreduras passadas feitas pelo Shodan, não por este '
                   'projeto. Em IP de CDN (Cloudflare etc.) os dados são da borda da CDN, não do servidor do site. '
                   'Só a contagem de CVEs é publicada; a lista fica em dados/internetdb_privado.json.')


# ---------------------------------------------------------------- HTTP educado + cache
_local = threading.local()


def sessao():
    if not hasattr(_local, 's'):
        s = requests.Session()
        s.headers['User-Agent'] = f'Mozilla/5.0 (compatible; {UA})'
        _local.s = s
    return _local.s


class Educacao:
    """Um pedido por vez em cada host, com `atraso` segundos entre o fim de um e o início do próximo."""

    def __init__(self, atraso):
        self.atraso = atraso
        self.travas = defaultdict(threading.Lock)
        self.ultimo = {}
        self.t = threading.Lock()

    @contextmanager
    def vez(self, host):
        with self.t:
            trava = self.travas[host]
        with trava:
            espera = self.ultimo.get(host, 0) + self.atraso - time.monotonic()
            if espera > 0:
                time.sleep(espera)
            try:
                yield
            finally:
                self.ultimo[host] = time.monotonic()


EDUCACAO = Educacao(1.0)
RENOVAR = False


class Resposta:
    def __init__(self, r, corpo, truncado):
        self.status, self.url, self.headers, self.corpo, self.truncado = r.status_code, r.url, r.headers, corpo, truncado
        self.set_cookies = [c for x in list(r.history) + [r] for c in x.raw.headers.getlist('Set-Cookie')]

    def texto(self):
        cs = requests.utils.get_encoding_from_headers(self.headers) if 'charset' in \
            self.headers.get('content-type', '').lower() else None
        if not cs:
            m = re.search(rb'<meta[^>]+charset=["\']?([\w-]+)', self.corpo[:4096], re.I)
            cs = m.group(1).decode('ascii', 'ignore') if m else None
        if not cs:                                       # sem charset declarado: UTF-8 se for válido, senão Latin-1
            try:
                return self.corpo.decode('utf-8')
            except UnicodeDecodeError:
                cs = 'cp1252'
        try:
            return self.corpo.decode(cs, errors='replace')
        except LookupError:
            return self.corpo.decode('utf-8', errors='replace')


def pede(url, prazo=60, max_bytes=5_000_000, headers=None, verify=True, metodo='GET', data=None):
    """GET com prazo TOTAL (o crt.sh e o Wayback às vezes mandam bytes a conta-gotas) e teto de tamanho."""
    with EDUCACAO.vez(urlparse(url).hostname):
        fim = time.monotonic() + prazo
        with sessao().request(metodo, url, timeout=(15, min(30, prazo)), stream=True, headers=headers,
                              verify=verify, data=data) as r:
            partes, total, truncado = [], 0, False
            for pedaco in r.iter_content(64 * 1024):
                partes.append(pedaco)
                total += len(pedaco)
                if time.monotonic() > fim:
                    raise TimeoutError(f'passou de {prazo}s')
                if total > max_bytes:
                    truncado = True
                    break
            return Resposta(r, b''.join(partes), truncado)


def _arquivo_cache(tipo, chave):
    nome = re.sub(r'[^a-z0-9._-]', '_', chave.lower())
    if len(nome) > 100:
        nome = nome[:60] + '_' + hashlib.sha1(chave.encode()).hexdigest()[:16]
    return os.path.join(CACHE, tipo, nome + '.json')


def em_cache(tipo, chave, ttl=None):
    """Valor guardado, ou None (sem cache, expirado ou --renovar)."""
    if RENOVAR:
        return None
    arq = _arquivo_cache(tipo, chave)
    try:
        with open(arq, encoding='utf-8') as f:
            c = json.load(f)
    except (OSError, ValueError):
        return None
    if ttl is not None and time.time() - c.get('obtido_em', 0) > ttl:
        return None
    return c


def guarda(tipo, chave, valor):
    arq = _arquivo_cache(tipo, chave)
    os.makedirs(os.path.dirname(arq), exist_ok=True)
    with open(arq + '.tmp', 'w', encoding='utf-8') as f:
        json.dump({'chave': chave, 'obtido_em': time.time(), 'valor': valor}, f, ensure_ascii=False)
    os.replace(arq + '.tmp', arq)


class Falha(Exception):
    """Falha esperada de uma fonte (vira null + item em `erros`, sem traceback)."""


def hoje():
    return datetime.now(timezone.utc).date()


def data_iso(s):
    return s[:10] if s else None


# ---------------------------------------------------------------- base do CNPJ
def carrega_base(caminho):
    """Base do passo 1 (completa) ou, se ela ainda não existe, o cache bruto dos Estabelecimentos (parcial)."""
    base = {'raizes': set(), 'raizes_matriz': set(), 'por_cnpj': {}, 'email_raizes': defaultdict(set),
            'completa': False, 'origem': None}
    linhas = []
    if os.path.exists(caminho):
        with open(caminho, encoding='utf-8', newline='') as f:
            linhas = list(csv.DictReader(f))
        base['completa'], base['origem'] = True, os.path.relpath(caminho, AQUI)
    else:
        meses = sorted(glob.glob(os.path.join(DADOS, 'filtrado', '*')))
        arquivos = sorted(glob.glob(os.path.join(meses[-1], 'Estabelecimentos*.csv'))) if meses else []
        for arq in arquivos:
            with open(arq, encoding='utf-8', newline='') as f:
                for l in csv.DictReader(f):
                    linhas.append({'cnpj': l['cnpj_basico'] + l['cnpj_ordem'] + l['cnpj_dv'], 'razao_social': '',
                                   'nome_fantasia': l['nome_fantasia'], 'email': l['email'].strip().lower(),
                                   'matriz_filial': 'matriz' if l['matriz_filial'] == '1' else 'filial',
                                   'cnae_principal': l['cnae_principal']})
        if arquivos:
            base['origem'] = f'{len(arquivos)} arquivo(s) brutos em {os.path.relpath(meses[-1], AQUI)} (base PARCIAL)'
    for l in linhas:
        c = re.sub(r'\D', '', l.get('cnpj') or '')
        if len(c) != 14:
            continue
        base['raizes'].add(c[:8])
        if l.get('matriz_filial') == 'matriz':
            base['raizes_matriz'].add(c[:8])
        base['por_cnpj'][c] = l
        email = (l.get('email') or '').strip().lower()
        if '@' in email:
            h = host_de(email.split('@')[-1].strip('> '))
            if h and not email_gratuito(registravel(h)):
                base['email_raizes'][registravel(h)].add(c[:8])
    return base


def linha_do_cnpj(base, cnpj):
    if not cnpj:
        return None
    l = base['por_cnpj'].get(cnpj)
    if l is None:                                        # outra filial/matriz da mesma raiz
        l = next((x for c, x in base['por_cnpj'].items() if c[:8] == cnpj[:8]), None)
    return l


def dv_cnpj_ok(c):
    if len(c) != 14 or len(set(c)) == 1:
        return False
    def dv(base, pesos):
        s = sum(int(a) * b for a, b in zip(base, pesos)) % 11
        return '0' if s < 2 else str(11 - s)
    p1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    d1 = dv(c[:12], p1)
    return c[12] == d1 and c[13] == dv(c[:12] + d1, [6] + p1)


def primeiro_cnpj(v):
    for c in re.split(r'[|;,\s]+', str(v or '')):
        c = re.sub(r'\D', '', c)
        if len(c) == 14:
            return c
    return None


# ---------------------------------------------------------------- fonte: página inicial
def baixa_pagina(url, prazo=45):
    """Página (dict serializável) do cache ou da rede. Tenta https com verificação, depois sem, depois http."""
    c = em_cache('paginas', url, ttl=7 * 86400)
    if c is not None:
        return c['valor']
    cab = {'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
           'Accept-Language': 'pt-BR,pt;q=0.9,en;q=0.5'}
    fila, erro = [(url, True)], None
    while fila:
        u, verificar = fila.pop(0)
        try:
            r = pede(u, prazo=prazo, max_bytes=3_000_000, headers=cab, verify=verificar)
        except requests.exceptions.SSLError as e:
            erro = f'TLS: {str(e)[:120]}'
            if verificar:                                # certificado inválido: lê o conteúdo mesmo assim
                fila.append((u, False))
            continue
        except (requests.RequestException, TimeoutError) as e:
            erro = f'{type(e).__name__}: {str(e)[:120]}'
            if u.startswith('https://'):                 # sem HTTPS: tenta a porta 80
                fila.append(('http://' + u[8:], True))
            continue
        ctype = r.headers.get('content-type', '')
        valor = {'url_pedida': url, 'url_final': r.url, 'status': r.status, 'content_type': ctype,
                 'certificado_invalido': not verificar, 'set_cookies': r.set_cookies,
                 'headers': {k.lower(): v for k, v in r.headers.items()
                             if k.lower() in ('server', 'x-powered-by', 'x-generator', 'x-wix-request-id')},
                 'html': r.texto()[:2_000_000] if ('html' in ctype or not ctype) else '', 'truncado': r.truncado}
        guarda('paginas', url, valor)
        return valor
    raise Falha(f'página não abriu ({erro})')


def baixa_security_txt(url_final, verificar=True):
    p = urlparse(url_final)
    url = f'{p.scheme}://{p.netloc}/.well-known/security.txt'
    c = em_cache('security_txt', url, ttl=7 * 86400)
    if c is not None:
        return c['valor']
    try:
        r = pede(url, prazo=30, max_bytes=200_000, verify=verificar)
        ok = r.status == 200 and 'html' not in r.headers.get('content-type', '').lower() and \
            re.search(rb'(?im)^\s*contact\s*:', r.corpo) is not None
    except (requests.RequestException, TimeoutError):
        return None                                      # não grava: tenta de novo na próxima rodada
    guarda('security_txt', url, ok)
    return ok


def versao_tupla(v):
    return tuple(int(x) for x in re.findall(r'\d+', v or '')[:3])


def desatualizada(nome, versao):
    regras = MINIMO_SEGURO.get(nome)
    if not regras:
        return None
    if nome == 'AngularJS':
        return True
    if not versao:
        return None
    v = versao_tupla(versao)
    if not v:
        return None
    for linha, minimo in regras:                         # regras em ordem crescente de linha
        if linha is None or v[0] <= linha:
            return True if minimo is None else v < minimo
    return False


def descreve_minimos():
    """MINIMO_SEGURO em texto, para a legenda da interface."""
    saida = {}
    for nome, regras in MINIMO_SEGURO.items():
        partes = []
        for linha, minimo in regras:
            if minimo is None:
                partes.append(f'{linha}.x ou anterior: sempre')
            else:
                partes.append(('' if linha is None else f'linha {linha}.x: ') + '< ' + '.'.join(map(str, minimo)))
        saida[nome] = partes
    return saida


def detecta_bibliotecas(urls):
    achadas = {}
    for u in urls:
        p = urlparse(u)
        caminho = p.path.lower()
        for nome, rx_arq, rx_ver in BIBLIOTECAS:
            m = rx_arq.search(caminho)
            if not m:
                continue
            versao = next((g for g in m.groups() if g), None)
            if not versao:
                versao = next((x.group(1) for rx in rx_ver for x in [rx.search(u)] if x), None)
            if not versao and '/wp-includes/' in caminho:         # o WordPress põe a versão do jQuery em ?ver=
                q = re.search(r'(?:^|&)ver=' + VER, p.query)
                versao = q.group(1) if q else None
            if nome not in achadas or (versao and not achadas[nome]):
                achadas[nome] = versao
            break                                        # um arquivo é uma biblioteca só
    return [{'nome': n, 'versao': v, 'desatualizada': desatualizada(n, v)} for n, v in sorted(achadas.items())]


def detecta_cms(sopa, html, headers, urls):
    gens = [m.get('content', '') for m in sopa.find_all('meta', attrs={'name': re.compile('^generator$', re.I)})]
    if headers.get('x-generator'):
        gens.append(headers['x-generator'])
    for nome, rx in GERADORES:
        for g in gens:
            m = re.search(rx, g, re.I)
            if m:
                return nome, (m.group(1) if m.groups() and m.group(1) else None)
    if headers.get('x-wix-request-id'):
        return 'Wix', None
    for nome, rx in ASSINATURAS_CMS:
        if re.search(rx, html, re.I):
            versao = None
            if nome == 'WordPress':                      # ?ver= dos arquivos do núcleo (fora o jQuery) = versão do WP
                vs = Counter(q.group(1) for u in urls if '/wp-includes/' in u and '/jquery/' not in u
                             for q in [re.search(r'[?&]ver=' + VER + r'(?:&|$)', u)] if q)
                versao = vs.most_common(1)[0][0] if vs else None
            return nome, versao
    return None, None


def conta_cookies(set_cookies):
    total = sem_secure = sem_httponly = sem_samesite = 0
    for c in set_cookies:
        attrs = [a.strip().lower() for a in c.split(';')[1:]]
        total += 1
        sem_secure += 'secure' not in attrs
        sem_httponly += 'httponly' not in attrs
        sem_samesite += not any(a.startswith('samesite') for a in attrs)
    return {'total': total, 'sem_secure': sem_secure, 'sem_httponly': sem_httponly, 'sem_samesite': sem_samesite}


def analisa_pagina(pag, security_txt):
    html = pag['html'] or ''
    sopa = BeautifulSoup(html, 'html.parser')
    base = pag['url_final']
    recursos = []                                        # (tag, url) de sub-recursos carregados pela página
    for t in sopa.find_all(['script', 'img', 'iframe', 'source', 'video', 'audio', 'embed', 'link', 'object']):
        if t.name == 'link':
            rel = ' '.join(t.get('rel') or []).lower()
            if not any(k in rel for k in ('stylesheet', 'icon', 'preload', 'modulepreload')):
                continue
            u = t.get('href')
        else:
            u = t.get('src') or t.get('data')
        if u and not u.strip().lower().startswith(('data:', 'javascript:', 'blob:')):
            recursos.append(urljoin(base, u.strip()))
    titulo = sopa.title.get_text(' ', strip=True)[:150] if sopa.title else None
    cms, cms_versao = detecta_cms(sopa, html, pag.get('headers') or {}, recursos)
    texto_links = ' '.join(sem_acento(f'{a.get_text(" ", strip=True)} {a.get("href", "")}') for a in sopa.find_all('a'))
    html_min = sem_acento(html)
    return {
        'url_final': pag['url_final'],
        'status_http': pag['status'],
        'certificado_invalido': pag.get('certificado_invalido', False),
        'titulo': titulo or None,
        'cms': cms,
        'cms_versao': cms_versao,
        'cms_desatualizado': desatualizada(cms, cms_versao) if cms else None,
        'bibliotecas': detecta_bibliotecas(recursos),
        'rastreadores': [n for n, rx in RASTREADORES if rx.search(html)],
        'cookies': conta_cookies(pag.get('set_cookies') or []),
        'conteudo_misto': base.startswith('https://') and any(u.lower().startswith('http://') for u in recursos),
        'security_txt': security_txt,
        'politica_privacidade': bool(PRIVACIDADE.search(texto_links)),
        'banner_cookies': bool(CMPS.search(html_min) or FRASES_COOKIES.search(html_min)),
    }


def sinais_da_pagina(html):
    """Só o que a validação precisa (nada de texto da página vai para a saída)."""
    sopa = BeautifulSoup(html or '', 'html.parser')
    for t in sopa(['script', 'style', 'noscript']):
        t.decompose()
    texto = sem_acento(sopa.get_text(' '))
    cnpjs = {re.sub(r'\D', '', m) for m in ESTRUTURA_CNPJ.findall(html or '')}
    cnpjs |= set(CNPJ_SOLTO.findall(re.sub(r'[.\-/]', '', texto)))
    links = []
    for a in sopa.find_all('a'):
        alvo = sem_acento(f'{a.get_text(" ", strip=True)} {a.get("href", "")}')
        if re.search(r'contato|fale[ -]conosco|sobre|quem[ -]somos|institucional', alvo) and a.get('href'):
            links.append(a['href'])
    return {'cnpjs': sorted(c for c in cnpjs if dv_cnpj_ok(c)), 'municipio': bool(MUNICIPIO_RE.search(texto)),
            'cep': bool(CEP_RE.search(texto)), 'texto': re.sub(r'[^a-z0-9]+', ' ', texto), 'links_contato': links}


def fonte_pagina(ctx, sem_extras):
    """Página inicial (+ security.txt) para o enriquecimento e até 2 páginas de contato/sobre para a validação."""
    url = f'https://{ctx["host"]}/'
    pag = baixa_pagina(url)
    sinais = sinais_da_pagina(pag['html'])
    sinais['url_final'] = pag['url_final']
    sinais['paginas_lidas'] = 1
    stxt = baixa_security_txt(pag['url_final'], not pag.get('certificado_invalido')) if pag['status'] else None
    precisa_mais = not sem_extras and not ctx['gov_municipio'] and not ctx['fornecedor'] and \
        not (set(c[:8] for c in sinais['cnpjs']) & ctx['raizes_ref'])
    if precisa_mais:
        reg = registravel(urlparse(pag['url_final']).hostname or ctx['host'])
        extras = []
        for h in sinais['links_contato']:
            u = urljoin(pag['url_final'], h).split('#')[0]
            hh = urlparse(u).hostname
            if hh and registravel(hh) == reg and u.rstrip('/') != pag['url_final'].rstrip('/') and u not in extras \
                    and urlparse(u).scheme in ('http', 'https'):
                extras.append(u)
        if not extras:
            extras = [urljoin(pag['url_final'], '/contato')]
        for u in extras[:2]:
            try:
                p2 = baixa_pagina(u, prazo=30)
            except Falha:
                continue
            if p2['status'] != 200:
                continue
            s2 = sinais_da_pagina(p2['html'])
            sinais['paginas_lidas'] += 1
            sinais['cnpjs'] = sorted(set(sinais['cnpjs']) | set(s2['cnpjs']))
            sinais['municipio'] |= s2['municipio']
            sinais['cep'] |= s2['cep']
            sinais['texto'] += ' ' + s2['texto']
    return analisa_pagina(pag, stxt), sinais


# ---------------------------------------------------------------- fonte: RDAP
def consulta_rdap(reg):
    c = em_cache('rdap', reg, ttl=7 * 86400)
    if c is not None:
        return c['valor']
    url = (f'https://rdap.registro.br/domain/{reg}' if reg.endswith('.br') else f'https://rdap.org/domain/{reg}')
    for tentativa in range(3):
        try:
            r = pede(url, prazo=40, max_bytes=1_000_000, headers={'Accept': 'application/rdap+json'})
        except (requests.RequestException, TimeoutError) as e:
            erro = f'{type(e).__name__}'
            time.sleep(5)
            continue
        if r.status == 404:
            guarda('rdap', reg, {'_status': 404})
            return {'_status': 404}
        if r.status == 429 or r.status >= 500:
            erro = f'HTTP {r.status}'
            time.sleep(10 * (tentativa + 1))
            continue
        if r.status != 200:
            raise Falha(f'RDAP HTTP {r.status}')
        try:
            j = json.loads(r.corpo)
        except ValueError:
            raise Falha('RDAP: resposta não é JSON')
        guarda('rdap', reg, j)
        return j
    raise Falha(f'RDAP sem resposta ({erro})')


def interpreta_rdap(j, reg):
    """-> (bloco público do enriquecimento, raiz do CNPJ do titular ou None). Nunca devolve nome nem CPF."""
    if j.get('_status') == 404:
        return {'encontrado': False, 'criado': None, 'expira': None, 'dias_para_expirar': None, 'status': [],
                'titular': 'desconhecido', 'zona_delegada': None}, None
    objeto = (j.get('ldhName') or j.get('handle') or '').lower().rstrip('.')
    zona = objeto if objeto and objeto != reg and reg.endswith('.' + objeto) else None
    eventos = {e.get('eventAction'): e.get('eventDate') for e in j.get('events', [])}
    titular, raiz = 'desconhecido', None
    if not zona:
        for ent in j.get('entities', []):
            if 'registrant' not in (ent.get('roles') or []):
                continue
            ids = [re.sub(r'\D', '', ent.get('handle') or '')] + \
                  [re.sub(r'\D', '', p.get('identifier', '')) for p in ent.get('publicIds', [])
                   if (p.get('type') or '').lower() == 'cnpj']
            cnpj = next((x for x in ids if len(x) == 14), None)
            if cnpj:
                titular, raiz = 'pessoa_juridica', cnpj[:8]
            elif reg.endswith('.br'):
                titular = 'pessoa_fisica'                 # o Registro.br esconde o CPF: sem handle de CNPJ = PF
            break
    expira = data_iso(eventos.get('expiration')) if not zona else None
    dias = (date.fromisoformat(expira) - hoje()).days if expira else None
    return {'encontrado': True,
            'criado': data_iso(eventos.get('registration')) if not zona else None,
            'expira': expira, 'dias_para_expirar': dias,
            'status': j.get('status', []) if not zona else [],
            'titular': titular, 'zona_delegada': zona}, raiz


# ---------------------------------------------------------------- fonte: InternetDB
def consulta_internetdb(ip):
    c = em_cache('internetdb', ip, ttl=7 * 86400)
    if c is not None:
        return c['valor']
    r = pede(f'https://internetdb.shodan.io/{ip}', prazo=30, max_bytes=500_000)
    if r.status == 404:
        valor = {}
    elif r.status == 200:
        valor = json.loads(r.corpo)
        if 'detail' in valor and 'ports' not in valor:      # "No information available"
            valor = {}
    else:
        raise Falha(f'InternetDB HTTP {r.status} para um IP')
    guarda('internetdb', ip, valor)
    return valor


# ---------------------------------------------------------------- fonte: reputação
def carrega_listas(ttl):
    listas, estados = {}, {}
    for nome, (url, tipo) in LISTAS_REPUTACAO.items():
        c = em_cache('listas', nome, ttl=ttl)
        texto = c['valor'] if c else None
        if texto is None:
            try:
                r = pede(url, prazo=120, max_bytes=50_000_000)
                if r.status != 200:
                    raise Falha(f'HTTP {r.status}')
                texto = r.texto()
                guarda('listas', nome, texto)
            except (requests.RequestException, TimeoutError, Falha) as e:
                estados[nome] = f'falhou ({type(e).__name__}: {str(e)[:80]})'
                continue
        hosts = set()
        for l in texto.splitlines():
            l = l.strip()
            if not l or l.startswith('#'):
                continue
            h = (urlparse(l).hostname if tipo == 'url' else l.split()[-1]) or ''
            hosts.add(h.lower().strip('.'))
        listas[nome] = hosts
        estados[nome] = f'ok ({len(hosts)} hosts)'
    chave = os.environ.get('ABUSECH_AUTH_KEY')
    estados['URLhaus'] = 'ok (API por host)' if chave else 'pulada (exige ABUSECH_AUTH_KEY desde out/2026)'
    return listas, estados, chave


def urlhaus_host(host, chave):
    c = em_cache('urlhaus', host, ttl=86400)
    if c is not None:
        return c['valor']
    r = pede('https://urlhaus-api.abuse.ch/v1/host/', prazo=30, metodo='POST', data={'host': host},
             headers={'Auth-Key': chave})
    if r.status != 200:
        raise Falha(f'URLhaus HTTP {r.status}')
    j = json.loads(r.corpo)
    valor = j.get('query_status') == 'ok' and int(j.get('url_count') or 0) > 0
    guarda('urlhaus', host, valor)
    return valor


def fonte_reputacao(ctx, listas, chave):
    alvos = {ctx['host'], ctx['dominio'], ctx['reg'], 'www.' + ctx['reg']}
    achou = [n for n, hosts in listas.items() if alvos & hosts]
    consultadas = list(listas)
    if chave:
        if any(urlhaus_host(h, chave) for h in sorted({ctx['host'], ctx['reg']})):
            achou.append('URLhaus')
        consultadas.append('URLhaus')
    if not consultadas:
        raise Falha('nenhuma lista de reputação disponível')
    return {'listado': bool(achou), 'listas': achou, 'listas_consultadas': consultadas}


# ---------------------------------------------------------------- fonte: Wayback Machine
def fonte_wayback(ctx):
    host = ctx['host']
    url = (f'https://web.archive.org/cdx/search/cdx?url={host}&fl=timestamp&collapse=timestamp:8&limit=5000')
    c = em_cache('wayback', host, ttl=30 * 86400)
    if c is not None:
        linhas = c['valor']
    else:
        for tentativa in range(2):
            try:
                r = pede(url, prazo=90, max_bytes=2_000_000)
            except (requests.RequestException, TimeoutError) as e:
                erro = type(e).__name__
                continue
            if r.status == 200:
                break
            erro = f'HTTP {r.status}'
            time.sleep(5)
        else:
            raise Falha(f'Wayback sem resposta ({erro})')
        linhas = [l for l in r.texto().split() if re.fullmatch(r'\d{14}', l)]
        guarda('wayback', host, linhas)
    f = lambda ts: f'{ts[:4]}-{ts[4:6]}-{ts[6:8]}'
    return {'primeiro_registro': f(min(linhas)) if linhas else None,
            'ultimo_registro': f(max(linhas)) if linhas else None,
            'capturas_aprox': len(linhas), 'capturas_teto': len(linhas) >= 5000,
            'obs': 'dias distintos com captura da página inicial'}


# ---------------------------------------------------------------- fonte: Certificate Transparency
NORMALIZA_EMISSOR = [(r"let'?s encrypt", "Let's Encrypt"), (r'google trust', 'Google Trust Services'),
                     (r'sectigo|comodo', 'Sectigo'), (r'digicert|rapidssl|geotrust|thawte', 'DigiCert'),
                     (r'amazon', 'Amazon'), (r'cpanel', 'cPanel'), (r'zerossl', 'ZeroSSL'), (r'globalsign', 'GlobalSign'),
                     (r'cloudflare', 'Cloudflare'), (r'microsoft', 'Microsoft'), (r'godaddy|starfield', 'GoDaddy'),
                     (r'certisign', 'Certisign'), (r'ssl\.com', 'SSL.com'), (r'entrust', 'Entrust'),
                     (r'buypass', 'Buypass'), (r'actalis', 'Actalis'), (r'serpro|icp-brasil', 'ICP-Brasil')]


def emissor(issuer_name):
    m = re.search(r'(?:^|,\s*)O=("[^"]+"|[^,]+)', issuer_name or '')
    org = (m.group(1).strip('"') if m else issuer_name or '?').strip()
    for rx, nome in NORMALIZA_EMISSOR:
        if re.search(rx, org, re.I):
            return nome
    return re.sub(r',?\s*(inc\.?|llc|ltd\.?|limited|s\.?a\.?|nv-sa|gmbh)$', '', org, flags=re.I).strip() or '?'


class OrcamentoCT:
    def __init__(self, segundos):
        self.fim = time.monotonic() + segundos
        self.esgotado = False

    def resta(self):
        return self.fim - time.monotonic()


def consulta_crtsh(q, prazo, orcamento):
    url = f'https://crt.sh/?q={q}&output=json&deduplicate=Y'
    c = em_cache('ct', q, ttl=14 * 86400)
    if c is not None:
        return c['valor']
    erro = None
    for tentativa in range(2):
        if orcamento.resta() < 5:
            orcamento.esgotado = True
            raise Falha('orçamento de tempo do crt.sh esgotado')
        try:
            r = pede(url, prazo=min(prazo, orcamento.resta()), max_bytes=40_000_000)
        except (requests.RequestException, TimeoutError) as e:
            erro = f'{type(e).__name__}'
            continue
        if r.status == 200:
            try:
                valor = json.loads(r.corpo)
            except ValueError:
                erro = 'resposta não é JSON (truncada?)'
                continue
            guarda('ct', q, valor)
            return valor
        erro = f'HTTP {r.status}'                        # o crt.sh devolve 404/502 a esmo
        time.sleep(5)
    raise Falha(f'crt.sh sem resposta ({erro})')


def fonte_ct(ctx, prazo, orcamento):
    host = ctx['host']
    certs, falhas = {}, []
    for q in (f'%25.{host}', host):
        try:
            for e in consulta_crtsh(q, prazo, orcamento):
                certs[e.get('id')] = e
        except Falha as e:
            falhas.append(str(e))
    if len(falhas) == 2:
        raise Falha(falhas[0] if falhas[0] == falhas[1] else '; '.join(falhas))
    nomes = set()
    for e in certs.values():
        for n in (e.get('name_value') or '').split():
            n = n.strip().lower().lstrip('*.')
            if n != host and n.endswith('.' + host) and re.fullmatch(r'[a-z0-9.-]+', n):
                nomes.add(n)
    datas = sorted(e['not_before'][:10] for e in certs.values() if e.get('not_before'))
    return {'certificados': len(certs),
            'emissores': dict(Counter(emissor(e.get('issuer_name')) for e in certs.values()).most_common()),
            'primeiro': datas[0] if datas else None, 'ultimo': datas[-1] if datas else None,
            'subdominios': sorted(nomes)[:30], 'subdominios_total': len(nomes),
            'parcial': bool(falhas),
            'obs': ('nenhum certificado com este nome: o host deve usar um certificado curinga do domínio pai'
                    if not certs else None)}


# ---------------------------------------------------------------- validação
def tokens_nome(nomes):
    """Palavras distintivas (4+ letras) dos nomes da organização."""
    saida = []
    for n in nomes:
        n = sem_acento(n or '')
        if re.search(r'escritorio contabil provavel|orgao municipal de', n):
            continue
        n = n.replace('(plataforma compartilhada do fornecedor)', '')
        # 'Consórcio ... (CONDOESTE)': o nome de fora e a sigla de dentro dos parênteses valem separados
        for parte in [re.sub(r'\([^)]*\)', ' ', n)] + re.findall(r'\(([^)]*)\)', n):
            ts = [t for t in re.findall(r'[a-z0-9]{4,}', parte) if t not in PALAVRAS_GENERICAS]
            if ts:
                saida.append(ts)
    return saida


def nome_na_pagina(nomes, texto):
    for ts in tokens_nome(nomes):
        achou = sum(f' {t} ' in f' {texto} ' for t in ts)
        if (len(ts) <= 2 and achou == len(ts)) or (len(ts) > 2 and achou * 3 >= len(ts) * 2):
            return True
    return False


def fornecedor_de(host):
    return next((s for s in D2.FORNECEDORES_SISTEMAS if host == s or host.endswith('.' + s)), None)


def contexto(d, base, por_dominio_csv):
    dom = (d.get('dominio') or '').lower().strip('.')
    host = (d.get('host_testado') or dom).lower().strip('.')
    linha_csv = por_dominio_csv.get(dom) or {}
    cnpj = primeiro_cnpj(d.get('cnpj')) or primeiro_cnpj(linha_csv.get('cnpj'))
    fontes = d.get('fontes') or [f for f in (linha_csv.get('fontes') or '').split('|') if f]
    reg = registravel(dom)
    raizes_email = base['email_raizes'].get(reg, set())
    # Sem CNPJ atribuído, as raízes com e-mail no domínio viram referência, mas só se o domínio veio do e-mail do
    # CNPJ (um host achado no portal da Prefeitura não é da empresa que por acaso usa e-mail nele).
    raizes_ref = {cnpj[:8]} if cnpj else (set(raizes_email) if 'cnpj_email' in fontes and
                                          0 < len(raizes_email) < MINIMO_COMPARTILHADO else set())
    linha = linha_do_cnpj(base, cnpj)
    nomes = [d.get('entidade') or linha_csv.get('entidade') or '']
    if linha:
        nomes += [linha.get('razao_social') or '', linha.get('nome_fantasia') or '']
    gov = reg.endswith(('.gov.br', '.leg.br'))
    return {'dominio': dom, 'host': host, 'reg': reg, 'cnpj': cnpj, 'fontes': fontes, 'nomes': [n for n in nomes if n],
            'linha': linha, 'raizes_email': raizes_email, 'raizes_ref': raizes_ref,
            'categoria': d.get('categoria') or linha_csv.get('categoria') or '',
            'entidade': d.get('entidade') or '', 'gov': gov,
            'gov_municipio': gov and reg.endswith(('.es.gov.br', '.es.leg.br')) and tem_token(reg),
            'fornecedor': fornecedor_de(host), 'ips': ((d.get('dns') or {}).get('ips') or [])[:8]}


def valida(ctx, base, rdap_raiz, rdap_bloco, sinais):
    ev = []
    add = lambda tipo, detalhe, peso: ev.append({'tipo': tipo, 'detalhe': detalhe, 'peso': peso})
    ref = set(ctx['raizes_ref'])
    raizes_mun = base['raizes']

    # --- RDAP (Registro.br): titular do domínio
    if rdap_bloco is not None:
        if rdap_bloco.get('zona_delegada'):
            add('rdap_titular_cnpj', f'domínio sob {rdap_bloco["zona_delegada"]} (zona delegada): o RDAP só mostra o '
                                     'gestor da zona, não o órgão', 0)
        elif not rdap_bloco.get('encontrado'):
            add('rdap_titular_cnpj', 'domínio não encontrado no RDAP', 0)
        elif rdap_bloco['titular'] == 'pessoa_fisica':
            add('rdap_titular_cnpj', 'titular é pessoa física (oculto)', P_RDAP_PF)
        elif rdap_raiz is None:
            add('rdap_titular_cnpj', 'titular não informado pelo registro (RDAP sem dados do titular)', 0)
        elif ctx['fornecedor']:
            local = ' (o fornecedor tem estabelecimento no município)' if rdap_raiz in raizes_mun else ''
            add('rdap_titular_cnpj', f'titular PJ é o fornecedor da plataforma (esperado){local}', 0)
        elif rdap_raiz in ref:
            add('rdap_titular_cnpj', 'titular PJ: CNPJ confere com o do domínio', P_RDAP_CONFERE)
        elif ref:
            if rdap_raiz in raizes_mun:
                add('rdap_titular_cnpj', 'titular PJ não confere: é outra empresa do município (agência? contador?)',
                    P_RDAP_OUTRO_LOCAL)
            else:
                add('rdap_titular_cnpj', 'titular PJ não confere: domínio registrado em nome de outra empresa',
                    P_RDAP_OUTRO)
        elif rdap_raiz in raizes_mun:
            add('rdap_titular_cnpj', 'titular PJ é estabelecimento do município', P_RDAP_TITULAR_LOCAL)
            ref = {rdap_raiz}                            # vira a referência para o CNPJ citado na página
        elif base['completa']:
            add('rdap_titular_cnpj', 'titular PJ de fora do município (sem CNPJ de referência)', P_RDAP_OUTRO_LOCAL)
        else:
            add('rdap_titular_cnpj', 'titular PJ não achado na base do CNPJ (base parcial: inconclusivo)', 0)

    # --- página: CNPJ, município, nome
    if sinais is not None:
        raizes_pag = {c[:8] for c in sinais['cnpjs']}
        if raizes_pag & ref:
            add('pagina_cita_cnpj', 'página cita o CNPJ do domínio', P_PAG_CNPJ)
        elif not ref and raizes_pag & raizes_mun:
            add('pagina_cita_cnpj', 'página cita CNPJ de estabelecimento do município', P_PAG_CNPJ_LOCAL)
        elif raizes_pag and (ref or base['completa']):
            add('pagina_cita_cnpj', 'página só cita CNPJ(s) que não são do domínio (desenvolvedor? matriz?)',
                P_PAG_OUTRO_CNPJ)
        if sinais['municipio'] or sinais['cep']:
            onde = ' e '.join(x for x, ok in (('o nome do município', sinais['municipio']),
                                              ('CEP do município', sinais['cep'])) if ok)
            add('pagina_cita_municipio', f'página cita {onde}', P_PAG_MUNICIPIO)
        if nome_na_pagina(ctx['nomes'], sinais['texto']):
            add('pagina_cita_nome', 'página cita o nome da organização', P_PAG_NOME)
        final = urlparse(sinais.get('url_final') or '').hostname
        if final and registravel(final) != ctx['reg']:
            add('redireciona_outro_dominio', f'página inicial redireciona para {registravel(final)}', P_REDIRECIONA)

    # --- fontes da descoberta (passo 2)
    portais = sorted(f for f in ctx['fontes'] if f.startswith('portal_'))
    if portais:
        add('link_portal_oficial', 'linkado no portal ' + ' e '.join(
            {'portal_prefeitura': 'da Prefeitura', 'portal_camara': 'da Câmara'}.get(p, p) for p in portais), P_PORTAL)
    if ctx['gov_municipio']:
        add('dominio_oficial_gov', f'{ctx["reg"]}: domínio governamental com o nome do município', P_GOV_MUNICIPIO)
    elif ctx['gov'] and ctx['reg'] in D2.CONSORCIOS:
        add('dominio_oficial_gov', 'domínio .gov.br de consórcio intermunicipal de que o município participa',
            P_GOV_CONSORCIO)
    elif ctx['gov']:
        add('dominio_oficial_gov', 'domínio .gov.br/.leg.br de outro ente (prova que é público, não que é do município)',
            P_GOV_OUTRO)
    if 'semente' in ctx['fontes']:
        add('semente_curada', 'está na lista conferida à mão (sementes.csv)', P_SEMENTE)
    if 'osm' in ctx['fontes']:
        add('osm_no_municipio', 'site de um ponto do OpenStreetMap dentro do município', P_OSM)
    if not ctx['gov'] and tem_token(ctx['host']):
        add('nome_dominio_municipio', 'o nome do host traz o nome/sigla do município', P_NOME_DOMINIO)
    if 'cnpj_email' in ctx['fontes'] or (ctx['cnpj'] and ctx['cnpj'][:8] in ctx['raizes_email']):
        add('email_cnpj', 'domínio do e-mail cadastrado no CNPJ (fraco: pode ser contador, provedor ou fornecedor)',
            P_EMAIL)

    n_raizes = len(ctx['raizes_email'])
    m = re.search(r'e-mail em (\d+) CNPJs', ctx['entidade'])
    n_raizes = max(n_raizes, int(m.group(1)) if m else 0)
    # e-mail do órgão em vários CNPJs públicos (Município e fundos municipais) não é escritório contábil
    if n_raizes >= MINIMO_COMPARTILHADO and not ctx['gov'] and             ('cnpj_email' in ctx['fontes'] or ctx['categoria'] == 'escritorio_contabil'):
        dono = ctx['cnpj'] and ((ctx['linha'] and D2.nome_bate(ctx['dominio'], {
            'razao_social': ctx['linha'].get('razao_social') or '', 'nome_fantasia': ctx['linha'].get('nome_fantasia') or ''}))
            or rdap_raiz == ctx['cnpj'][:8])
        if dono:
            add('dominio_compartilhado', f'e-mail em {n_raizes} CNPJs, mas o domínio foi atribuído ao próprio dono', 0)
        else:
            add('dominio_compartilhado', f'e-mail cadastrado em {n_raizes} CNPJs diferentes (contador, provedor de internet ou fornecedor): '
                                         'não serve para atribuir o domínio às empresas clientes', P_COMPARTILHADO)

    if ctx['fornecedor']:
        tipo = ('subdomínio dedicado ao município na plataforma' if tem_token(ctx['host'])
                else 'host compartilhado (vários clientes) da plataforma')
        add('fornecedor_compartilhado', f'{tipo} {ctx["fornecedor"]}: o TLS medido é o do fornecedor', 0)

    # --- escopo: organização de fora com só uma filial/agência no município (BB, Caixa, cooperativas de
    #     crédito, Correios, operadoras, inclusive .gov.br federais como a Caixa). O domínio pode ser dela, mas não é local:
    #     fica fora das estatísticas do município (status nao_confirmado com resumo explícito).
    filial_externa = bool(ctx['cnpj'] and not ctx['gov_municipio'] and not ctx['fornecedor'] and base['completa']
                          and ctx['cnpj'][:8] not in base['raizes_matriz'])
    if filial_externa:
        add('filial_rede_externa', 'a organização só tem filial/agência no município; a matriz e o domínio são '
                                   'de outra cidade (rede regional ou nacional): fora do escopo local', 0)

    # --- status
    pontos = sum(e['peso'] for e in ev)
    fortes_pos = [e for e in ev if e['peso'] >= FORTE]
    fortes_neg = [e for e in ev if e['peso'] <= -FORTE]
    if fortes_neg and not fortes_pos:
        status = 'descartado' if pontos <= -20 else 'nao_confirmado'
    elif fortes_neg:
        status = 'provavel'
    elif ctx['fornecedor']:
        status = 'provavel' if pontos >= 20 else 'nao_confirmado'
    elif fortes_pos and pontos >= 50:
        status = 'confirmado'
    elif pontos >= 30 or fortes_pos:
        status = 'provavel'
    else:
        status = 'nao_confirmado'
    if filial_externa and status in ('confirmado', 'provavel'):
        status = 'nao_confirmado'
        ev.sort(key=lambda e: (-abs(e['peso']), e['tipo']))
        return {'status': status, 'pontuacao': pontos, 'evidencias': ev,
                'resumo': 'domínio da rede (matriz fora do município): só uma filial/agência aqui, fora do escopo local'}
    ev.sort(key=lambda e: (-abs(e['peso']), e['tipo']))
    principais = [e['tipo'] for e in ev if e['peso']][:3]
    resumo = {
        'confirmado': 'confirmado por ' + ', '.join(e['tipo'] for e in fortes_pos),
        'provavel': ('conflito entre evidências fortes' if fortes_neg and fortes_pos else
                     'plataforma de fornecedor: TLS do fornecedor' if ctx['fornecedor'] else
                     'indícios sem confirmação forte: ' + ', '.join(principais)),
        'nao_confirmado': ('indícios fracos ou contraditórios: ' + ', '.join(principais)) if principais
                          else 'nenhuma evidência a favor',
        'descartado': 'evidência forte contra: ' + ', '.join(e['tipo'] for e in fortes_neg),
    }[status]
    return {'status': status, 'pontuacao': pontos, 'resumo': resumo, 'evidencias': ev}


# ---------------------------------------------------------------- execução
def roda(tarefas, trabalhadores, rotulo):
    """tarefas: {chave: função sem argumentos} -> {chave: (valor, erro)}."""
    saida = {}
    if not tarefas:
        return saida
    t0 = time.time()

    def um(item):
        k, f = item
        try:
            return k, (f(), None)
        except Falha as e:
            return k, (None, str(e))
        except Exception as e:                           # uma fonte com defeito não derruba as outras
            return k, (None, f'{type(e).__name__}: {str(e)[:150]}')

    with ThreadPoolExecutor(trabalhadores) as ex:
        for k, r in ex.map(um, tarefas.items()):
            saida[k] = r
    ok = sum(1 for v, e in saida.values() if e is None)
    print(f'  {rotulo}: {ok}/{len(saida)} ok em {time.time() - t0:.0f}s', flush=True)
    return saida


def main():
    global RENOVAR
    if not sys.stdout.isatty():                          # saída redirecionada no Windows: evita cp1252
        sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--scan', default=os.path.join(DADOS, 'resultados_scan.json'))
    ap.add_argument('--saida', default=os.path.join(DADOS, 'resultados_scan_enriquecido.json'))
    ap.add_argument('--cnpj', default=os.path.join(DADOS, 'cnpj_sao_gabriel_da_palha.csv'),
                    help='CSV do passo 1; sem ele usa o cache bruto de dados/filtrado/ (base parcial)')
    ap.add_argument('--dominios', default=os.path.join(DADOS, 'dominios.csv'))
    ap.add_argument('--privado', default=os.path.join(DADOS, 'internetdb_privado.json'),
                    help='lista completa de CVEs/hostnames do InternetDB (não publicar)')
    ap.add_argument('--limite', type=int, help='processa só os N primeiros domínios (os outros saem sem validação)')
    for f in ('ct', 'pagina', 'rdap', 'internetdb', 'reputacao', 'wayback'):
        ap.add_argument(f'--sem-{f}', action='store_true', help=f'não consulta a fonte {f}')
    ap.add_argument('--sem-paginas-extras', action='store_true', help='não lê contato/sobre para achar o CNPJ')
    ap.add_argument('--trabalhadores', type=int, default=6, help='páginas baixadas em paralelo (hosts diferentes)')
    ap.add_argument('--atraso', type=float, default=1.0, help='pausa (s) entre pedidos ao mesmo host')
    ap.add_argument('--ct-prazo', type=int, default=60, help='prazo total (s) de cada consulta ao crt.sh')
    ap.add_argument('--ct-orcamento', type=int, default=900, help='tempo total máximo (s) gasto no crt.sh')
    ap.add_argument('--ttl-listas', type=float, default=6, help='horas até baixar de novo as listas de reputação')
    ap.add_argument('--renovar', action='store_true', help='ignora o cache (as respostas novas são gravadas)')
    a = ap.parse_args()
    RENOVAR = a.renovar
    EDUCACAO.atraso = a.atraso
    t0 = time.time()

    if not os.path.exists(a.scan):
        print(f'[erro] {a.scan} não existe: rode o pqscan antes')
        return 1
    with open(a.scan, encoding='utf-8') as f:
        scan = json.load(f)
    por_dominio_csv = {}
    if os.path.exists(a.dominios):
        with open(a.dominios, encoding='utf-8', newline='') as f:
            por_dominio_csv = {l['dominio'].strip().lower(): l for l in csv.DictReader(
                l for l in f if not l.lstrip().startswith('#'))}
    base = carrega_base(a.cnpj)
    print(f'Base do CNPJ: {base["origem"] or "nenhuma"} ({len(base["raizes"])} raízes, '
          f'{len(base["email_raizes"])} domínios de e-mail próprios)')
    if not base['completa']:
        print('  [aviso] sem o CSV do passo 1: "titular de fora do município" não é concluído e não há razão social')

    todos = scan.get('dominios', [])
    alvos = todos[:a.limite] if a.limite else todos
    ctxs = [contexto(d, base, por_dominio_csv) for d in alvos]
    print(f'{len(alvos)} domínios para validar e enriquecer' +
          (f' (de {len(todos)}; --limite {a.limite})' if a.limite else ''))

    # ---- coleta: cada fonte com o seu pool; a educação por host serializa quem cai no mesmo servidor
    pulos = {f: getattr(a, 'sem_' + f) for f in ('ct', 'pagina', 'rdap', 'internetdb', 'reputacao', 'wayback')}
    estados_fontes = {f: 'pulada (--sem-' + f + ')' for f, p in pulos.items() if p}
    listas, estados_listas, chave_abuse = ({}, {}, None)
    if not pulos['reputacao']:
        listas, estados_listas, chave_abuse = carrega_listas(a.ttl_listas * 3600)
    orc = OrcamentoCT(a.ct_orcamento)
    hosts = sorted({c['host'] for c in ctxs})
    regs = sorted({c['reg'] for c in ctxs})
    ips = sorted({ip for c in ctxs for ip in c['ips']})
    planos = {
        'pagina': ({h: (lambda c=c: fonte_pagina(c, a.sem_paginas_extras)) for c in ctxs for h in [c['host']]},
                   a.trabalhadores),
        'rdap': ({r: (lambda r=r: consulta_rdap(r)) for r in regs}, 1),
        'internetdb': ({ip: (lambda ip=ip: consulta_internetdb(ip)) for ip in ips}, 2),
        'wayback': ({c['host']: (lambda c=c: fonte_wayback(c)) for c in ctxs}, 1),
        'ct': ({c['host']: (lambda c=c: fonte_ct(c, a.ct_prazo, orc)) for c in ctxs}, 1),
        'reputacao': ({c['host']: (lambda c=c: fonte_reputacao(c, listas, chave_abuse)) for c in ctxs}, 4),
    }
    print('Coletando (' + ', '.join(f for f in planos if not pulos[f]) + ')...', flush=True)
    resultados = {}
    with ThreadPoolExecutor(len(planos)) as ex:
        futuros = {f: ex.submit(roda, tarefas, n, f) for f, (tarefas, n) in planos.items() if not pulos[f]}
        for f, fut in futuros.items():
            resultados[f] = fut.result()

    # ---- montagem por domínio
    privado = {}
    cont_status, cobertura = Counter(), defaultdict(Counter)
    for d, c in zip(alvos, ctxs):
        enr, erros = {}, []

        def pega(fonte, chave):
            if pulos[fonte]:
                cobertura[fonte]['pulada'] += 1
                return None
            v, e = resultados[fonte].get(chave, (None, 'sem tarefa'))
            if e:
                erros.append({'fonte': fonte, 'motivo': e})
                cobertura[fonte]['falhou'] += 1
            else:
                cobertura[fonte]['ok'] += 1
            return v

        pag = pega('pagina', c['host'])
        enr['pagina'], sinais = pag if pag else (None, None)
        rdap_raiz = rdap_bloco = None
        j = pega('rdap', c['reg'])
        if j is not None:
            try:
                rdap_bloco, rdap_raiz = interpreta_rdap(j, c['reg'])
            except Exception as e:
                erros.append({'fonte': 'rdap', 'motivo': f'resposta inesperada ({type(e).__name__})'})
        enr['rdap'] = rdap_bloco
        enr['ct'] = pega('ct', c['host'])
        enr['wayback'] = pega('wayback', c['host'])
        enr['reputacao'] = pega('reputacao', c['host'])
        enr['internetdb'] = None
        if not pulos['internetdb']:
            if not c['ips']:
                erros.append({'fonte': 'internetdb', 'motivo': 'sem IP no resultado do scan'})
                cobertura['internetdb']['falhou'] += 1
            else:
                portas, vulns, tags, com_dados, falhas = set(), set(), set(), 0, 0
                for ip in c['ips']:
                    v, e = resultados['internetdb'].get(ip, (None, 'sem tarefa'))
                    if e:
                        falhas += 1
                        continue
                    if v:
                        com_dados += 1
                        portas |= set(v.get('ports') or [])
                        vulns |= set(v.get('vulns') or [])
                        tags |= set(v.get('tags') or [])
                        p = privado.setdefault(ip, {k: v.get(k) for k in ('ports', 'cpes', 'vulns', 'hostnames', 'tags')})
                        p.setdefault('dominios', [])
                        p['dominios'] = sorted(set(p['dominios']) | {c['dominio']})
                if falhas == len(c['ips']):
                    erros.append({'fonte': 'internetdb', 'motivo': 'InternetDB não respondeu para nenhum IP'})
                    cobertura['internetdb']['falhou'] += 1
                else:
                    org = ((d.get('hospedagem') or {}).get('org') or '').lower()
                    enr['internetdb'] = {'origem': 'shodan_internetdb', 'ips_consultados': len(c['ips']) - falhas,
                                         'ips_com_dados': com_dados, 'portas': sorted(portas),
                                         'cves_total': len(vulns), 'tags': sorted(tags),
                                         'cdn': 'cdn' in tags or any(k in org for k in ('cloudflare', 'akamai',
                                                                                         'fastly', 'cloudfront'))}
                    cobertura['internetdb']['ok'] += 1
        enr['erros'] = erros
        try:
            d['validacao'] = valida(c, base, rdap_raiz, rdap_bloco, sinais)
        except Exception as e:
            d['validacao'] = None
            erros.append({'fonte': 'validacao', 'motivo': f'{type(e).__name__}: {str(e)[:150]}'})
        d['enriquecimento'] = enr
        cont_status[(d['validacao'] or {}).get('status')] += 1
    for d in todos[len(alvos):]:
        d.setdefault('validacao', None)
        d.setdefault('enriquecimento', None)

    for f in planos:
        if f not in estados_fontes:
            cb = cobertura[f]
            estados_fontes[f] = f'ok {cb["ok"]}, falhou {cb["falhou"]}'
    if orc.esgotado:
        estados_fontes['ct'] += f' (orçamento de {a.ct_orcamento}s esgotado)'
    scan['enriquecido_em'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    scan['enriquecimento_fontes'] = {**estados_fontes, 'listas_reputacao': estados_listas,
                                     'base_cnpj': base['origem'], 'base_cnpj_completa': base['completa']}
    scan['enriquecimento_notas'] = {
        'internetdb': NOTA_INTERNETDB,
        'validacao': 'pontuação = soma dos pesos; evidência forte = |peso| >= 40; ver 05_validar_e_enriquecer.py',
        'desatualizada': descreve_minimos(),
    }
    os.makedirs(os.path.dirname(os.path.abspath(a.saida)), exist_ok=True)
    with open(a.saida + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(scan, f, ensure_ascii=False, indent=1)
    os.replace(a.saida + '.tmp', a.saida)
    if privado:
        with open(a.privado + '.tmp', 'w', encoding='utf-8') as f:
            json.dump({'gerado_em': scan['enriquecido_em'], 'aviso': 'NÃO PUBLICAR. ' + NOTA_INTERNETDB,
                       'ips': privado}, f, ensure_ascii=False, indent=1)
        os.replace(a.privado + '.tmp', a.privado)

    # ---- resumo
    print(f'\n{"domínio":44} {"status":15} {"pts":>4}  evidências (peso)')
    for d in alvos:
        v = d['validacao'] or {}
        evs = ' '.join(f'{e["tipo"]}({e["peso"]:+d})' for e in v.get('evidencias', []))
        print(f'{d["dominio"][:44]:44} {v.get("status", "-"):15} {v.get("pontuacao", 0):>4}  {evs}')
    print('\nStatus: ' + ', '.join(f'{k} {n}' for k, n in cont_status.most_common()))
    print('Fontes:')
    for k, v in estados_fontes.items():
        print(f'  {k:12} {v}')
    for k, v in estados_listas.items():
        print(f'    {k:14} {v}')
    erros = Counter((e['fonte'], e['motivo'][:70]) for d in alvos for e in (d['enriquecimento'] or {}).get('erros', []))
    if erros:
        print('Falhas:')
        for (fonte, motivo), n in erros.most_common(15):
            print(f'  {fonte:10} {n:3}x {motivo}')
    print(f'\nGravado em {a.saida} ({time.time() - t0:.0f}s)' +
          (f'; CVEs por IP em {a.privado} (não publicar)' if privado else ''))
    return 0


if __name__ == '__main__':
    sys.exit(main())

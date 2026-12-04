"""Passo 2: domínios web das organizações públicas e privadas do município.

Junta cinco fontes e grava a lista de hosts que o scanner (pqscan, em Rust) vai testar:
  1. cnpj_email         domínio do e-mail cadastrado no CNPJ (saída do passo 1); provedores gratuitos saem,
                        e domínios repetidos em muitos CNPJs viram escritório contábil (ver abaixo);
  2. portal_prefeitura  links externos do portal da Prefeitura (home + um nível de páginas internas);
     portal_camara      idem para o portal da Câmara;
  3. osm                pontos do OpenStreetMap dentro do limite do município com website/e-mail;
  4. crtsh              subdomínios achados nos logs de Certificate Transparency (opcional, --crtsh);
  5. semente            sementes.csv, lista editável à mão com as entidades públicas conhecidas.

Pegadinha do CNPJ: muita empresa pequena cadastra o e-mail do CONTADOR. Um domínio que aparece em
3 ou mais raízes de CNPJ diferentes é tratado como escritório contábil: atribuído ao CNPJ cujo nome bate
com o domínio (de preferência CNAE 6920-6/01), ou marcado como "escritório contábil provável" sem CNPJ.

No fim só ficam os domínios que resolvem no DNS; o resto vai para dominios_descartados.csv com o motivo.

Saída (contrato lido pelo pqscan, não mudar as colunas):
  dados/dominios.csv              dominio,entidade,cnpj,setor,categoria,cnae,fontes   (fontes separadas por |)
  dados/dominios_descartados.csv  dominio,motivo,fontes,detalhe

Uso:
  python 02_descobrir_dominios.py                          # CNPJ + portais + OSM + sementes
  python 02_descobrir_dominios.py --crtsh                  # + subdomínios do crt.sh (lento)
  python 02_descobrir_dominios.py --sem-osm --cnpj outro.csv --saida dados/teste.csv
"""
import argparse, csv, json, os, re, socket, sys, threading, time, unicodedata
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse, unquote

import requests
from bs4 import BeautifulSoup
try:
    import truststore; truststore.inject_into_ssl()      # usa o repositório de certificados do sistema
except ImportError:
    pass

AQUI = os.path.dirname(os.path.abspath(__file__))
UA = 'pesquisa-academica-pq-tls/0.1'
CAMPOS = ['dominio', 'entidade', 'cnpj', 'setor', 'categoria', 'cnae', 'fontes']
CAMPOS_DESC = ['dominio', 'motivo', 'fontes', 'detalhe']

MUNICIPIO = 'São Gabriel da Palha'
PORTAIS = {   # fonte -> (url, entidade dona do portal, categoria)
    'portal_prefeitura': ('https://saogabriel.es.gov.br/', 'Prefeitura Municipal de São Gabriel da Palha', 'prefeitura'),
    'portal_camara': ('https://www.camarasgp.es.gov.br/', 'Câmara Municipal de São Gabriel da Palha', 'camara'),
}
# Pedaços de nome que amarram um host ao município (saogabrieldapalha-es.portaltp.com.br, defesacivilsgp.com.br...)
TOKENS_MUNICIPIO = ('saogabriel', 'sao-gabriel', 'sgpalha', 'sgp')

# ---------------------------------------------------------------- sufixos e domínio registrável
# Segundo nível do .br (registro.br) e terceiro nível dos governos estaduais (es.gov.br, es.leg.br...).
SLD_BR = set('''adm adv agr am app arq art ato b bet bio blog bmd cim cng cnt com coop def des det dev ecn eco edu
emp enf eng esp etc eti far flog fm fnd fot fst g12 geo ggf gov imb ind inf jor jus leg lel log mat med mil mp mus
net nom not ntr odo ong org ppg pro psc psi qsl rec seg slg srv tc tec teo tmp trd tur tv vet vlog wiki zlg
bhz poa rio sjc vix'''.split())
UFS = set('ac al am ap ba ce df es go ma mg ms mt pa pb pe pi pr rj rn ro rr rs sc se sp to'.split())
# Plataformas onde cada cliente ganha um subdomínio: o host inteiro é que identifica a organização.
SUBDOMINIO_DE_CLIENTE = ('wixsite.com', 'business.site', 'negocio.site', 'blogspot.com', 'blogspot.com.br',
                         'webnode.page', 'webnode.com.br', 'wordpress.com', 'github.io', 'netlify.app', 'vercel.app',
                         'godaddysites.com', 'nuvemshop.com.br', 'lojaintegrada.com.br', 'mercadoshops.com.br',
                         'ueniweb.com', 'site123.me', 'carrd.co', 'square.site', 'weebly.com', 'jimdosite.com')


def registravel(host):
    """Domínio registrável (empresa.com.br, saogabriel.es.gov.br), sem depender de tldextract."""
    host = host.lower().strip('.')
    p = host.split('.')
    if len(p) < 2:
        return host
    for suf in SUBDOMINIO_DE_CLIENTE:
        if host.endswith('.' + suf):
            return '.'.join(p[-(suf.count('.') + 2):])
    if p[-1] == 'br':
        if len(p) >= 4 and p[-2] in ('gov', 'leg', 'jus', 'mp', 'def') and p[-3] in UFS:
            return '.'.join(p[-4:])
        if len(p) >= 3 and p[-2] in SLD_BR:
            return '.'.join(p[-3:])
        return '.'.join(p[-2:])
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in ('com', 'net', 'org', 'gov', 'edu', 'co', 'ac'):
        return '.'.join(p[-3:])
    return '.'.join(p[-2:])


def termina_em(host, sufixos):
    return any(host == s or host.endswith('.' + s) for s in sufixos)


def host_de(url):
    """Hostname de uma URL ou de algo parecido ('www.loja.com.br', '@perfil' -> None)."""
    url = (url or '').strip()
    if not url or url.startswith('@') or ' ' in url:
        return None
    if '://' not in url:
        url = 'http://' + url
    try:
        h = urlparse(url).hostname
    except ValueError:
        return None
    if not h or '.' not in h or re.fullmatch(r'[\d.]+', h):
        return None
    try:
        return h.encode('idna').decode('ascii').lower().strip('.')
    except UnicodeError:
        return None


def tem_token(texto):
    t = (texto or '').lower()
    return any(k in t for k in TOKENS_MUNICIPIO)


def sem_acento(s):
    s = unicodedata.normalize('NFKD', s or '')
    return ''.join(c for c in s if not unicodedata.combining(c)).lower()


# ---------------------------------------------------------------- listas de descarte
# Provedores de e-mail gratuitos/de provedor de acesso: o domínio não é da organização.
EMAIL_GRATUITO = set('''gmail.com googlemail.com gmail.com.br hotmail.com hotmail.com.br hotmail.es hotmail.fr live.com
live.com.br msn.com outlook.com outlook.com.br outlook.pt windowslive.com yahoo.com yahoo.com.br ymail.com rocketmail.com
bol.com.br uol.com.br terra.com.br ig.com.br igmail.com.br superig.com.br pop.com.br click21.com.br ibest.com.br
icloud.com me.com mac.com globo.com globomail.com zipmail.com.br r7.com oi.com.br aol.com protonmail.com proton.me
gmx.com gmx.net mail.com email.com zoho.com yandex.com yandex.ru tutanota.com veloxmail.com.br brturbo.com.br
itelefonica.com.br telefonica.com.br vivo.com.br tim.com.br claro.com.br netsite.com.br sercomtel.com.br
onda.com.br ieg.com.br bandnet.com.br folha.com.br estadao.com.br infonet.com.br yahoo.com.ar hotmail.it
escelsa.com.br bandeirantes.com.br nwk.com.br'''.split())
# Marcas de webmail: pega erros de digitação comuns no cadastro (gmai.com, hotmial.com, gmail.com.br...).
MARCAS_WEBMAIL_RE = re.compile(r'^(g?mail|gmai|gmial|gamil|gmeil|gmal|hotmai|hotmal|hotmial|hormail|hotamil|homail|'
                            r'hotmaill|yahoo|yaho|outlook|outllok|outlok|bol|uol|terra|icloud|live)$')


EMAIL_GRATUITO |= {'slmail.me', 'simplelogin.com', 'duck.com', 'hey.com', 'gmail.co', 'hotmail.co'}
# Marcas longas o bastante para comparar por distância de edição sem pegar nomes de empresas por acaso.
MARCAS_WEBMAIL = ('gmail', 'hotmail', 'outlook', 'yahoo', 'icloud', 'googlemail', 'bol', 'uol', 'live', 'terra')


def distancia(a, b):
    """Distância de Damerau-Levenshtein (com transposição de vizinhos), suficiente para nomes curtos."""
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def email_digitado_errado(dom):
    """gmaail.com, gmil.com, hotimail.com, oltlook.com, iahoo.com.br, gmail.co... (erros no cadastro do CNPJ).
    Só compara com marcas de 5+ letras e aceita no máximo 1 erro (inserção, troca, remoção ou transposição),
    para não descartar empresas reais de nome parecido (ex.: hotelmail ≠ hotmail)."""
    rot = dom.split('.')[0]
    for m in MARCAS_WEBMAIL:
        if len(m) < 5 or rot == m:
            continue
        if distancia(rot, m) <= 1:
            return True
    return False


def dominio_lixo(dom):
    """com.com, net.com, aaaaa.com, teste.com: preenchimento inválido do campo de e-mail."""
    rot = dom.split('.')[0]
    return (rot in ('com', 'net', 'org', 'www', 'email', 'mail', 'teste', 'test', 'nao', 'naotem', 'sem', 'x', 'xx')
            or bool(re.fullmatch(r'(.)\1{2,}', rot)) or len(rot) < 2)


def email_gratuito(dom):
    rot, _, suf = dom.partition('.')
    return (dom in EMAIL_GRATUITO or rot in MARCAS_WEBMAIL
            or (suf in ('com', 'com.br', 'net', 'net.br', 'br') and bool(MARCAS_WEBMAIL_RE.match(rot))))

REDES_SOCIAIS = ('facebook.com', 'fb.com', 'fb.me', 'instagram.com', 'instagr.am', 'whatsapp.com', 'wa.me',
                 'twitter.com', 'x.com', 'youtube.com', 'youtu.be', 'flickr.com', 'linkedin.com', 'tiktok.com',
                 'pinterest.com', 'threads.net', 'telegram.me', 't.me', 'linktr.ee', 'kwai.com', 'spotify.com',
                 'soundcloud.com', 'vimeo.com')
PLATAFORMAS_GENERICAS = ('google.com', 'google.com.br', 'goo.gl', 'g.page', 'maps.app.goo.gl', 'googleapis.com',
                         'gstatic.com', 'googletagmanager.com', 'google-analytics.com', 'doubleclick.net',
                         'microsoft.com', 'office.com', 'live.com', 'apple.com', 'adobe.com', 'mozilla.org',
                         'orchardproject.net', 'unpkg.com', 'jsdelivr.net', 'cloudflare.com', 'jquery.com',
                         'bootstrapcdn.com', 'fontawesome.com', 'wordpress.org', 'w3.org', 'addtoany.com',
                         'sharethis.com', 'ifood.com.br', 'booking.com', 'tripadvisor.com', 'tripadvisor.com.br',
                         'mercadolivre.com.br', 'olx.com.br', 'wikipedia.org', 'ibge.gov.br', 'bit.ly',
                         'atricon.org.br', 'amunes.org.br', 'cnm.org.br', 'shopee.com.br', 'canva.com',
                         'agapeconsultoria.com.br')
# Fornecedores de sistemas municipais: só vale o link profundo (serviço do município), não a home do fornecedor.
FORNECEDORES_SISTEMAS = ('cloud.el.com.br', 'el.com.br', 'portaltp.com.br', 'legislacaocompilada.com.br',
                         'fourinfosistemas.com.br', 'rgsystem.com.br', 'ipm.com.br', 'betha.cloud', 'betha.com.br', 'governancabrasil.com.br',
                         'smarapd.com.br', 'tecnosweb.com.br', 'e-gov.betha.com.br', 'sigp.com.br')
# Consórcios intermunicipais de que o município faz parte (linkados no portal da Prefeitura).
CONSORCIOS = {
    'cimnoroeste.com.br': 'Consórcio Intermunicipal Multifinalitário do Noroeste do ES (CIM Noroeste)',
    'condoeste.es.gov.br': 'Consórcio Público para Tratamento e Destinação Final de Resíduos Sólidos (CONDOESTE)',
}
# Subdomínios que o cPanel cria sozinho: mesmo servidor do domínio principal, não acrescentam nada ao scan.
SUB_CPANEL = ('cpanel', 'webdisk', 'cpcalendars', 'cpcontacts', 'autodiscover', 'autoconfig', 'whm', 'webmail',
              'mail', 'ftp', 'www', 'mta-sts', '_dmarc')
EXT_BINARIAS = re.compile(r'\.(pdf|jpe?g|png|gif|webp|svg|ico|zip|rar|7z|docx?|xlsx?|pptx?|odt|ods|mp[34]|avi|'
                          r'mov|css|js|xml|txt|csv)$', re.I)


class Coleta:
    """Guarda candidatos (dominio -> registro) e descartes (dominio -> motivo), com fontes acumuladas."""

    def __init__(self):
        self.reg = {}
        self.desc = {}
        self.trava = threading.Lock()

    def add(self, dominio, fonte, entidade='', cnpj='', setor='desconhecido', categoria='', cnae='', peso=1):
        """peso = quão específica é a atribuição (3 semente, 2 CNPJ identificado, 1 nome conhecido, 0 genérico)."""
        dominio = dominio.lower().strip('.')
        with self.trava:
            r = self.reg.get(dominio)
            novo = dict(dominio=dominio, entidade=entidade, cnpj=cnpj, setor=setor, categoria=categoria, cnae=cnae,
                        fontes={fonte}, peso=peso)
            if r is None:
                self.reg[dominio] = novo
                return
            r['fontes'].add(fonte)
            if peso > r['peso']:                         # a atribuição mais específica manda; o resto completa
                novo['fontes'] = r['fontes']
                for k in ('entidade', 'cnpj', 'cnae', 'categoria'):
                    novo[k] = novo[k] or r[k]
                if novo['setor'] == 'desconhecido':
                    novo['setor'] = r['setor']
                self.reg[dominio] = novo
            else:
                for k, v in (('entidade', entidade), ('cnpj', cnpj), ('cnae', cnae), ('categoria', categoria)):
                    r[k] = r[k] or v
                if r['setor'] == 'desconhecido':
                    r['setor'] = setor

    def descarta(self, dominio, motivo, fonte, detalhe=''):
        dominio = (dominio or '').lower().strip('.')
        if not dominio:
            return
        with self.trava:
            d = self.desc.setdefault(dominio, dict(dominio=dominio, motivo=motivo, fontes=set(), detalhe=detalhe))
            d['fontes'].add(fonte)
            if detalhe and not d['detalhe']:
                d['detalhe'] = detalhe


def motivo_descarte_generico(host):
    """Motivo para descartar um host de plataforma genérica, ou None se ele pode ser de uma organização local."""
    if termina_em(host, REDES_SOCIAIS):
        return 'rede_social'
    if termina_em(host, PLATAFORMAS_GENERICAS):
        return 'plataforma_generica'
    if host.endswith('.gov.br') or host == 'gov.br':
        reg = registravel(host)
        if host.endswith('.es.gov.br') and (tem_token(reg) or reg in CONSORCIOS):
            return None                                  # portal municipal ou consórcio do município
        if host.endswith('.es.gov.br'):
            return 'plataforma_estadual'
        partes = host.split('.')
        return 'governo_de_outro_ente' if len(partes) >= 4 and partes[-3] in UFS else 'plataforma_federal'
    return None


# ---------------------------------------------------------------- fonte 1: CNPJ
CONTABIL = re.compile(r'contab|contador|contadores|escritorio|assessoria|consultoria|fiscal|tributar')


def categoria_cnpj(l):
    setor = {'publico': 'publico', 'privado': 'privado', 'terceiro_setor': 'terceiro_setor'}.get(l['setor'], 'desconhecido')
    nat = sem_acento(l['natureza_descricao'])
    cnae = l['cnae_principal'] or ''
    if cnae.startswith('692'):
        return setor, 'escritorio_contabil'
    if setor == 'publico':
        for chave, cat in (('legislativo', 'camara'), ('municipio', 'prefeitura'), ('autarquia', 'autarquia'),
                           ('fundacao', 'fundacao_publica'), ('fundo', 'fundo_publico'), ('consorcio', 'consorcio_publico'),
                           ('empresa publica', 'empresa_estatal'), ('economia mista', 'empresa_estatal')):
            if chave in nat:
                return setor, cat
        return setor, 'orgao_publico'
    if setor == 'terceiro_setor':
        for chave, cat in (('notarial', 'cartorio'), ('associacao', 'associacao'), ('fundacao', 'fundacao'),
                           ('religiosa', 'organizacao_religiosa'), ('sindical', 'sindicato'),
                           ('partido', 'partido_politico'), ('condominio', 'condominio')):
            if chave in nat:
                return setor, cat
        return setor, 'entidade_sem_fins_lucrativos'
    if 'cooperativa' in nat:
        return setor, 'cooperativa'
    return setor, 'empresa'


def nome_bate(dominio, l):
    """O rótulo do domínio aparece no nome da empresa? (contabilsilva.com.br ~ 'CONTABIL SILVA LTDA')."""
    rot = re.sub(r'[^a-z0-9]', '', registravel(dominio).split('.')[0])
    if len(rot) < 4:
        return False
    nomes = [re.sub(r'[^a-z0-9]', '', sem_acento(n)) for n in (l['razao_social'], l['nome_fantasia']) if n]
    if any(rot in n or (len(n) >= 6 and n in rot) for n in nomes):
        return True
    # palavras de 5+ letras do nome presentes no rótulo (ex.: 'agrosilva' contém 'silva')
    palavras = {p for n in (l['razao_social'], l['nome_fantasia']) for p in re.findall(r'[a-z0-9]{5,}', sem_acento(n))}
    palavras -= {'ltda', 'comercio', 'servicos', 'industria', 'empresa', 'eireli', 'brasil', 'gabriel', 'palha'}
    return any(p in rot for p in palavras)


def nome_entidade(l):
    rs, nf = l['razao_social'].strip(), l['nome_fantasia'].strip()
    return f'{rs} ({nf})' if nf and sem_acento(nf) != sem_acento(rs) else (rs or nf)


def fonte_cnpj(col, caminho, minimo_contabil):
    if not os.path.exists(caminho):
        print(f'  [aviso] {caminho} ainda não existe (o passo 1 terminou?); fonte cnpj_email pulada')
        return 'pulada (arquivo ausente)'
    with open(caminho, encoding='utf-8', newline='') as f:
        linhas = list(csv.DictReader(f))
    por_dominio = defaultdict(list)
    sem_email = 0
    for l in linhas:
        email = (l.get('email') or '').strip().lower()
        if '@' not in email:
            sem_email += 1
            continue
        host = host_de(email.split('@')[-1].strip().strip('>').strip())
        if not host:
            col.descarta(email.split('@')[-1], 'email_invalido', 'cnpj_email', l['cnpj'])
            continue
        dom = registravel(host)
        if email_gratuito(dom) or host in EMAIL_GRATUITO:
            col.descarta(dom, 'email_gratuito', 'cnpj_email')
            continue
        if email_digitado_errado(dom):
            col.descarta(dom, 'email_digitado_errado', 'cnpj_email', l['cnpj'])
            continue
        if dominio_lixo(dom):
            col.descarta(dom, 'email_invalido', 'cnpj_email', l['cnpj'])
            continue
        por_dominio[dom].append(l)

    contabeis = 0
    for dom, ls in por_dominio.items():
        raizes = {l['cnpj'][:8] for l in ls}
        if len(raizes) >= minimo_contabil or (CONTABIL.search(dom.split('.')[0]) and
                                              not any(l['cnae_principal'].startswith('692') for l in ls)
                                              and len(raizes) > 1):
            publicos = sum(l['setor'] == 'publico' for l in ls)
            if dom.endswith('.gov.br') or publicos * 2 > len(ls):
                # e-mail do órgão em vários CNPJs públicos (Município, fundos municipais...): fica com o mais central
                ls.sort(key=lambda l: (not nome_bate(dom, l), 'municipio' not in sem_acento(l['natureza_descricao'])
                                       and 'legislativo' not in sem_acento(l['natureza_descricao']),
                                       l['matriz_filial'] != 'matriz'))
                d = ls[0]
                setor, cat = categoria_cnpj(d)
                col.add(dom, 'cnpj_email', nome_entidade(d), d['cnpj'], setor, cat, d['cnae_principal'], peso=2)
                continue
            # Domínio compartilhado: quase sempre o e-mail do contador cadastrado nos CNPJs dos clientes.
            contabeis += 1
            donos = [l for l in ls if nome_bate(dom, l)]
            donos.sort(key=lambda l: (not l['cnae_principal'].startswith('692'), l['matriz_filial'] != 'matriz'))
            if donos:
                d = donos[0]
                setor, cat = categoria_cnpj(d)
                if d['cnae_principal'].startswith('692') or CONTABIL.search(dom.split('.')[0]):
                    cat = 'escritorio_contabil'
                col.add(dom, 'cnpj_email', nome_entidade(d), d['cnpj'], setor, cat, d['cnae_principal'], peso=2)
            else:
                col.add(dom, 'cnpj_email', f'Escritório contábil provável (e-mail em {len(raizes)} CNPJs)', '',
                        'privado', 'escritorio_contabil', '6920601', peso=0)
            continue
        # Domínio de uma empresa só: prefere quem tem o nome parecido com o domínio, depois a matriz.
        ls.sort(key=lambda l: (not nome_bate(dom, l), l['matriz_filial'] != 'matriz'))
        d = ls[0]
        setor, cat = categoria_cnpj(d)
        if CONTABIL.search(dom.split('.')[0]) and not d['cnae_principal'].startswith('692') and not nome_bate(dom, d):
            col.add(dom, 'cnpj_email', 'Escritório contábil provável (e-mail do contador no CNPJ)', '',
                    'privado', 'escritorio_contabil', '6920601', peso=0)
        else:
            col.add(dom, 'cnpj_email', nome_entidade(d), d['cnpj'], setor, cat, d['cnae_principal'], peso=2)
    print(f'  CNPJ: {len(linhas)} estabelecimentos, {sem_email} sem e-mail, {len(por_dominio)} domínios próprios, '
          f'{contabeis} compartilhados (contábeis)')
    return 'ok'


# ---------------------------------------------------------------- fonte 2: portais
_local = threading.local()


def sessao():
    if not hasattr(_local, 's'):
        s = requests.Session()
        s.headers['User-Agent'] = f'Mozilla/5.0 (compatible; {UA})'
        _local.s = s
    return _local.s


def baixa_pagina(url, atraso):
    try:
        r = sessao().get(url, timeout=30)
        time.sleep(atraso)                               # educação com o servidor da prefeitura
        if r.status_code != 200 or 'html' not in r.headers.get('content-type', ''):
            return r.url, None
        return r.url, BeautifulSoup(r.content, 'html.parser')
    except requests.RequestException as e:
        return url, e


def links_da_pagina(base, sopa):
    """(url, texto) de links/iframes/forms e e-mails (mailto: e no texto da página)."""
    links, emails = [], set()
    for t in sopa.find_all(['a', 'iframe', 'form', 'area']):
        h = t.get('href') or t.get('src') or t.get('action')
        if not h:
            continue
        h = h.strip()
        if h.lower().startswith('mailto:'):
            emails.add(unquote(h[7:]).split('?')[0].strip().lower())
            continue
        if h.lower().startswith(('javascript:', 'tel:', '#', 'data:')):
            continue
        links.append((urljoin(base, h), t.get_text(' ', strip=True)[:60]))
    for sc in sopa.find_all('script'):                 # menus montados em JavaScript: url:"https://..."
        links += [(u, '') for u in re.findall(r'''https?://[^\s"'<>)]+''', sc.string or '')]
    emails |= {e.lower() for e in re.findall(r'[\w.+-]+@[\w-]+(?:\.[\w-]+)+', sopa.get_text(' '))}
    return links, emails


def classifica_externo(col, fonte, entidade_portal, url, host):
    """Decide o que fazer com um host externo achado no portal."""
    motivo = motivo_descarte_generico(host)
    if motivo:
        col.descarta(host, motivo, fonte, url[:150])
        return
    reg = registravel(host)
    if reg in CONSORCIOS:
        col.add(reg, fonte, CONSORCIOS[reg], '', 'publico', 'consorcio_publico', peso=1)
        return
    alvo_url = sem_acento(unquote(url))
    outro_portal = {registravel(urlparse(u).hostname): (e, c) for u, e, c in PORTAIS.values()}
    if reg in outro_portal:                              # a Prefeitura linkando a Câmara e vice-versa
        ent, cat = outro_portal[reg]
        col.add(reg, fonte, ent, '', 'publico', cat, peso=1)
    elif tem_token(reg):
        # domínio próprio de órgão municipal (defesacivilsgp.com.br) ou portal municipal .es.gov.br
        ent = entidade_por_nome(host) or f'Órgão municipal de São Gabriel da Palha ({reg})'
        cat = 'camara' if 'camara' in reg else 'orgao_municipal'
        col.add(reg, fonte, ent, '', 'publico', cat, peso=1)
    elif tem_token(host) or (tem_token(alvo_url) and termina_em(host, FORNECEDORES_SISTEMAS)):
        # sistema de fornecedor só do município (es-saogabrieldapalha-pm-nfs.cloud.el.com.br)
        # ou host do fornecedor com caminho do município (servicos.cloud.el.com.br/es-saogabrieldapalha-pm/)
        ent = entidade_por_nome(alvo_url) or entidade_portal
        if not tem_token(host):
            ent += ' (plataforma compartilhada do fornecedor)'
        col.add(host, fonte, ent, '', 'publico', 'sistema_terceirizado', peso=1)
    elif termina_em(host, FORNECEDORES_SISTEMAS) and (urlparse(url).path.strip('/') or urlparse(url).query):
        # link profundo para serviço do município em host compartilhado (contracheque, IPTU...)
        col.add(host, fonte, entidade_portal + ' (plataforma compartilhada do fornecedor)', '', 'publico',
                'sistema_terceirizado', peso=0)
    elif termina_em(host, FORNECEDORES_SISTEMAS):
        col.descarta(host, 'site_institucional_fornecedor', fonte, url[:150])
    elif tem_token(alvo_url):
        # pode ser sistema de um fornecedor que não está na lista, ou só uma notícia sobre a cidade
        col.descarta(host, 'revisar_link_cita_municipio', fonte, url[:150])
    else:
        col.descarta(host, 'link_externo_sem_vinculo', fonte, url[:150])


def entidade_por_nome(texto):
    t = sem_acento(texto)
    if 'iprev' in t or 'previd' in t:
        return 'Instituto de Previdência dos Servidores de São Gabriel da Palha (SGP-PREV)'
    if re.search(r'(^|[/.-])cm(saogabriel|sgp|[/.-]|$)|camara', t):
        return 'Câmara Municipal de São Gabriel da Palha'
    if 'defesacivil' in t:
        return 'Coordenadoria Municipal de Defesa Civil de São Gabriel da Palha'
    if 'saae' in t:
        return 'Serviço Autônomo de Água e Esgoto de São Gabriel da Palha (SAAE)'
    if '-pm' in t or 'prefeitura' in t:
        return 'Prefeitura Municipal de São Gabriel da Palha'
    return ''


def fonte_portal(col, fonte, url_home, entidade, categoria, max_paginas, atraso):
    proprio = registravel(urlparse(url_home).hostname)
    col.add(proprio, fonte, entidade, '', 'publico', categoria, peso=1)
    url, home = baixa_pagina(url_home, atraso)
    if not isinstance(home, BeautifulSoup):
        print(f'  [erro] {fonte}: home {url_home} não abriu ({home})')
        return f'falhou ({home})'
    paginas = [(url, home)]
    links, emails = links_da_pagina(url, home)
    internos = []
    for u, _ in links:
        u = u.split('#')[0]
        h = host_de(u)
        if h and registravel(h) == proprio and urlparse(u).scheme in ('http', 'https') \
                and not EXT_BINARIAS.search(urlparse(u).path) and u not in internos and u != url:
            internos.append(u)
    internos = internos[:max_paginas - 1]
    with ThreadPoolExecutor(3) as ex:                    # 3 conexões no máximo, com atraso entre pedidos
        for u, sopa in ex.map(lambda u: baixa_pagina(u, atraso), internos):
            if isinstance(sopa, BeautifulSoup):
                paginas.append((u, sopa))
    falhas = len(internos) + 1 - len(paginas)
    hosts = Counter()
    for u, sopa in paginas:
        ls, es = links_da_pagina(u, sopa)
        emails |= es
        for lu, _ in ls:
            h = host_de(lu)
            if not h or urlparse(lu).scheme not in ('http', 'https'):
                continue
            hosts[h] += 1
            if registravel(h) == proprio:
                if h != proprio and not h.startswith('www.'):
                    col.add(h, fonte, entidade, '', 'publico', categoria, peso=1)   # spl.camarasgp.es.gov.br
            else:
                classifica_externo(col, fonte, entidade, lu, h)
    for e in emails:
        h = host_de(e.split('@')[-1])
        if not h:
            continue
        reg = registravel(h)
        if email_gratuito(reg):
            col.descarta(reg, 'email_gratuito', fonte, e)
        elif reg == proprio:
            pass
        else:
            classifica_externo(col, fonte, entidade, 'mailto:' + e, reg)
    print(f'  {fonte}: {len(paginas)} páginas lidas ({falhas} falharam), {len(hosts)} hosts e {len(emails)} e-mails')
    return 'ok' if len(paginas) > 1 else 'parcial (só a home)'


# ---------------------------------------------------------------- fonte 3: OpenStreetMap
OVERPASS = ['https://z.overpass-api.de/api/interpreter', 'https://overpass-api.de/api/interpreter',
            'https://lz4.overpass-api.de/api/interpreter', 'https://overpass.private.coffee/api/interpreter',
            'https://overpass.kumi.systems/api/interpreter', 'https://maps.mail.ru/osm/tools/overpass/api/interpreter']
CONSULTA_OSM = '''[out:json][timeout:90];
area["name"="%s"]["admin_level"="8"]["boundary"="administrative"]->.a;
(nwr(area.a)["website"]; nwr(area.a)["contact:website"]; nwr(area.a)["url"];
 nwr(area.a)["email"]; nwr(area.a)["contact:email"];);
out tags center;'''


def setor_osm(t):
    if t.get('operator:type') in ('public', 'government') or t.get('office') == 'government' or \
            t.get('amenity') in ('townhall', 'police', 'fire_station', 'courthouse'):
        return 'publico', 'orgao_publico'
    if t.get('amenity') == 'place_of_worship' or t.get('office') in ('association', 'ngo', 'religion') or \
            t.get('club'):
        return 'terceiro_setor', 'associacao'
    if t.get('office') in ('accountant',):
        return 'privado', 'escritorio_contabil'
    if any(k in t for k in ('shop', 'craft', 'office', 'tourism', 'amenity', 'healthcare', 'industrial')):
        return 'privado', 'empresa'
    return 'desconhecido', 'estabelecimento'


def fonte_osm(col, tentativas=2):
    consulta = CONSULTA_OSM % MUNICIPIO
    elementos, erros = None, []
    for ep in OVERPASS:
        for t in range(tentativas):
            try:
                r = requests.post(ep, data={'data': consulta}, timeout=120, headers={'User-Agent': UA})
                if r.status_code == 200 and r.headers.get('content-type', '').startswith('application/json'):
                    elementos = r.json()['elements']
                    break
                erros.append(f'{urlparse(ep).hostname}: HTTP {r.status_code}')
            except (requests.RequestException, ValueError) as e:
                erros.append(f'{urlparse(ep).hostname}: {type(e).__name__}')
            time.sleep(3 * (t + 1))
        if elementos is not None:
            print(f'  OSM: {len(elementos)} pontos com site/e-mail (via {urlparse(ep).hostname})')
            break
    if elementos is None:
        print(f'  [erro] OSM: todos os servidores Overpass falharam: {"; ".join(erros)}')
        return 'falhou (' + '; '.join(erros[-3:]) + ')'
    for el in elementos:
        t = el.get('tags', {})
        nome = t.get('name') or t.get('brand') or t.get('operator') or f"osm {el['type']}/{el['id']}"
        setor, cat = setor_osm(t)
        for k in ('website', 'contact:website', 'url', 'email', 'contact:email'):
            v = (t.get(k) or '').strip()
            if not v:
                continue
            for item in re.split(r'[;,\s]+', v):
                if not item:
                    continue
                eh_email = '@' in item and not item.startswith('@')
                host = host_de(item.split('@')[-1] if eh_email else item)
                if not host:
                    col.descarta(item, 'nao_e_site', 'osm', f'{nome} [{k}]')
                    continue
                if eh_email:
                    dom = registravel(host)
                    if email_gratuito(dom):
                        col.descarta(dom, 'email_gratuito', 'osm', nome)
                        continue
                    host = dom
                motivo = motivo_descarte_generico(host)
                if motivo:
                    col.descarta(host, motivo, 'osm', f'{nome}: {item}')
                    continue
                if t.get('brand') or t.get('brand:wikidata'):
                    col.descarta(registravel(host), 'rede_nacional_marca', 'osm', nome)
                    continue
                reg = registravel(host)
                col.add(reg, 'osm', nome, '', setor, cat, peso=1)
    return 'ok'


# ---------------------------------------------------------------- fonte 4: crt.sh
def baixa_com_prazo(url, prazo):
    """GET com prazo TOTAL: o crt.sh às vezes manda bytes a conta-gotas e o timeout de leitura nunca estoura."""
    fim = time.monotonic() + prazo
    with requests.get(url, timeout=(15, 30), stream=True, headers={'User-Agent': UA}) as r:
        if r.status_code != 200:
            raise requests.HTTPError(f'HTTP {r.status_code}')
        partes = []
        for pedaco in r.iter_content(64 * 1024):
            partes.append(pedaco)
            if time.monotonic() > fim:
                raise TimeoutError(f'passou de {prazo}s')
        return b''.join(partes)


def consulta_crtsh(dominio, timeout, tentativas=2):
    """Nomes nos certificados de *.dominio, ou None se o crt.sh não respondeu (ele dá 502 e timeout à toa).

    Primeiro só os certificados válidos; se vier lista vazia, tenta com os expirados. Lista vazia com
    JSON válido é resposta definitiva (domínio sem certificado registrado), não falha.
    """
    for t in range(tentativas):
        respondeu, nomes = False, set()
        for extra in ('&exclude=expired', ''):
            try:
                dados = json.loads(baixa_com_prazo(f'https://crt.sh/?q=%25.{dominio}&output=json{extra}', timeout))
            except (requests.RequestException, ValueError, TimeoutError):
                continue
            respondeu = True
            nomes = {n.strip().lower().lstrip('*.') for e in dados for n in e.get('name_value', '').split()}
            nomes = {n for n in nomes if n == dominio or n.endswith('.' + dominio)}
            if nomes:
                return nomes
        if respondeu:
            return nomes
        time.sleep(5 * (t + 1))
    return None


def fonte_crtsh(col, maximo_privados, timeout, orcamento):
    """Consulta um domínio de cada vez (o crt.sh é lento e derruba quem abusa), dentro de um orçamento de tempo."""
    publicos = [r for r in col.reg.values() if r['setor'] == 'publico' and r['dominio'] == registravel(r['dominio'])
                and (tem_token(r['dominio']) or r['dominio'].endswith('.gov.br'))]
    privados = [r for r in col.reg.values() if r['setor'] != 'publico' and r['dominio'] == registravel(r['dominio'])]
    privados.sort(key=lambda r: (-r['peso'], r['dominio']))
    alvos = publicos + privados[:maximo_privados]
    print(f'  crt.sh: até {len(alvos)} domínios ({len(publicos)} públicos), orçamento de {orcamento}s', flush=True)
    ok = falhas = novos = 0
    t0 = time.time()
    for i, r in enumerate(alvos):
        if time.time() - t0 > orcamento:
            print(f'  crt.sh: orçamento de tempo esgotado; {len(alvos) - i} domínios ficaram sem consulta')
            falhas += len(alvos) - i
            break
        nomes = consulta_crtsh(r['dominio'], timeout)
        time.sleep(1.5)
        if nomes is None:
            falhas += 1
            print(f'    {r["dominio"]}: sem resposta', flush=True)
            continue
        ok += 1
        subs = sorted(nomes - {r['dominio']})
        print(f'    {r["dominio"]}: {len(subs)} nomes', flush=True)
        for n in subs:
            if n.split('.')[0] in SUB_CPANEL:
                col.descarta(n, 'subdominio_cpanel_ou_www', 'crtsh', r['dominio'])
                continue
            if n not in col.reg:
                novos += 1
            col.add(n, 'crtsh', r['entidade'], r['cnpj'], r['setor'], r['categoria'], r['cnae'], peso=0)
    print(f'  crt.sh: {ok} consultas ok, {falhas} sem resposta, {novos} subdomínios novos')
    return 'ok' if not falhas else (f'parcial ({falhas}/{len(alvos)} sem resposta)' if ok else 'falhou')


# ---------------------------------------------------------------- fonte 5: sementes
def fonte_sementes(col, caminho):
    if not os.path.exists(caminho):
        print(f'  [aviso] {caminho} não existe; sem sementes')
        return 'pulada (arquivo ausente)'
    n = 0
    with open(caminho, encoding='utf-8', newline='') as f:
        for l in csv.DictReader(l for l in f if not l.lstrip().startswith('#')):
            if not (l.get('dominio') or '').strip():
                continue
            col.add(l['dominio'].strip(), 'semente', l.get('entidade', ''), l.get('cnpj', ''),
                    l.get('setor') or 'desconhecido', l.get('categoria', ''), l.get('cnae', ''), peso=3)
            n += 1
    print(f'  sementes: {n} domínios')
    return 'ok'


# ---------------------------------------------------------------- DNS e gravação
def resolve(host):
    try:
        socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
        return True
    except (socket.gaierror, UnicodeError, OSError):
        return False


def filtra_dns(col, trabalhadores):
    """Mantém só quem resolve; se o domínio puro não resolver, tenta www.dominio (e fica com ele)."""
    doms = list(col.reg)
    with ThreadPoolExecutor(trabalhadores) as ex:
        ok = dict(zip(doms, ex.map(resolve, doms)))
        sem = [d for d in doms if not ok[d] and not d.startswith('www.')]
        com_www = dict(zip(sem, ex.map(lambda d: resolve('www.' + d), sem)))
    final = Coleta()
    final.desc = col.desc
    for d in doms:
        r = col.reg[d]
        alvo = d if ok[d] else ('www.' + d if com_www.get(d) else None)
        if alvo is None:
            col.desc.pop(d, None)
            col.descarta(d, 'sem_dns', '|'.join(sorted(r['fontes'])), r['entidade'][:80])
            continue
        for fonte in sorted(r['fontes']):
            final.add(alvo, fonte, r['entidade'], r['cnpj'], r['setor'], r['categoria'], r['cnae'], r['peso'])
    for d in final.reg:                                  # um domínio aceito não fica também nos descartes
        final.desc.pop(d, None)
    return final


def grava(col, saida, saida_desc):
    os.makedirs(os.path.dirname(os.path.abspath(saida)), exist_ok=True)
    ordem = {'publico': 0, 'terceiro_setor': 1, 'privado': 2, 'desconhecido': 3}
    with open(saida, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, CAMPOS)
        w.writeheader()
        for r in sorted(col.reg.values(), key=lambda r: (ordem.get(r['setor'], 9), r['categoria'], r['dominio'])):
            w.writerow({**{k: r[k] for k in CAMPOS if k != 'fontes'}, 'fontes': '|'.join(sorted(r['fontes']))})
    with open(saida_desc, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, CAMPOS_DESC)
        w.writeheader()
        for d in sorted(col.desc.values(), key=lambda d: (d['motivo'], d['dominio'])):
            w.writerow({**d, 'fontes': '|'.join(sorted(d['fontes']))})


def resumo(col, estados, saida, saida_desc):
    print(f'\n{len(col.reg)} domínios gravados em {saida}')
    print(f'{len(col.desc)} descartados em {saida_desc}')
    print('\nPor fonte (um domínio pode ter várias):')
    for k, v in Counter(f for r in col.reg.values() for f in r['fontes']).most_common():
        print(f'  {k:18} {v}')
    print('Por setor:')
    for k, v in Counter(r['setor'] for r in col.reg.values()).most_common():
        print(f'  {k:18} {v}')
    print('Por categoria:')
    for k, v in Counter(r['categoria'] for r in col.reg.values()).most_common():
        print(f'  {k:28} {v}')
    print('Descartes por motivo:')
    for k, v in Counter(d['motivo'] for d in col.desc.values()).most_common():
        print(f'  {k:28} {v}')
    print('Situação das fontes:')
    for k, v in estados.items():
        print(f'  {k:18} {v}')


def main():
    if not sys.stdout.isatty():                          # saída redirecionada no Windows: evita cp1252
        sys.stdout.reconfigure(encoding='utf-8', errors='replace', line_buffering=True)
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--cnpj', default=os.path.join(AQUI, 'dados', 'cnpj_sao_gabriel_da_palha.csv'),
                    help='CSV do passo 1 (padrão: dados/cnpj_sao_gabriel_da_palha.csv)')
    ap.add_argument('--sementes', default=os.path.join(AQUI, 'sementes.csv'))
    ap.add_argument('--saida', default=os.path.join(AQUI, 'dados', 'dominios.csv'))
    ap.add_argument('--sem-osm', action='store_true', help='não consulta o OpenStreetMap')
    ap.add_argument('--sem-portais', action='store_true', help='não varre os portais da Prefeitura e da Câmara')
    ap.add_argument('--crtsh', action='store_true', help='busca subdomínios no crt.sh (lento e instável)')
    ap.add_argument('--crtsh-max', type=int, default=40, help='máximo de domínios privados consultados no crt.sh')
    ap.add_argument('--crtsh-timeout', type=int, default=60, help='timeout (s) de cada consulta ao crt.sh')
    ap.add_argument('--crtsh-orcamento', type=int, default=900, help='tempo total máximo (s) gasto no crt.sh')
    ap.add_argument('--max-paginas', type=int, default=60, help='páginas lidas por portal (home + um nível)')
    ap.add_argument('--atraso', type=float, default=0.5, help='pausa (s) depois de cada página baixada')
    ap.add_argument('--minimo-contabil', type=int, default=3,
                    help='raízes de CNPJ distintas com o mesmo domínio para tratá-lo como escritório contábil')
    ap.add_argument('--trabalhadores-dns', type=int, default=32)
    a = ap.parse_args()
    saida_desc = os.path.join(os.path.dirname(os.path.abspath(a.saida)), 'dominios_descartados.csv')
    if os.path.basename(a.saida) != 'dominios.csv':
        saida_desc = os.path.splitext(a.saida)[0] + '_descartados.csv'

    col = Coleta()
    estados = {}
    print('Fonte: sementes')
    estados['semente'] = fonte_sementes(col, a.sementes)
    print('Fonte: CNPJ')
    estados['cnpj_email'] = fonte_cnpj(col, a.cnpj, a.minimo_contabil)
    if a.sem_portais:
        estados['portais'] = 'pulada (--sem-portais)'
    else:
        print('Fonte: portais')
        with ThreadPoolExecutor(len(PORTAIS)) as ex:
            fut = {f: ex.submit(fonte_portal, col, f, u, ent, cat, a.max_paginas, a.atraso)
                   for f, (u, ent, cat) in PORTAIS.items()}
            for f, x in fut.items():
                try:
                    estados[f] = x.result()
                except Exception as e:                   # uma fonte com defeito não derruba as outras
                    estados[f] = f'falhou ({type(e).__name__}: {e})'
                    print(f'  [erro] {f}: {e}')
    if a.sem_osm:
        estados['osm'] = 'pulada (--sem-osm)'
    else:
        print('Fonte: OpenStreetMap')
        try:
            estados['osm'] = fonte_osm(col)
        except Exception as e:
            estados['osm'] = f'falhou ({type(e).__name__}: {e})'

    print(f'Conferindo DNS de {len(col.reg)} candidatos...')
    col = filtra_dns(col, a.trabalhadores_dns)
    if a.crtsh:                                          # só quem resolve vale a consulta ao crt.sh
        print('Fonte: crt.sh')
        try:
            estados['crtsh'] = fonte_crtsh(col, a.crtsh_max, a.crtsh_timeout, a.crtsh_orcamento)
        except Exception as e:
            estados['crtsh'] = f'falhou ({type(e).__name__}: {e})'
        print(f'Conferindo DNS de {len(col.reg)} candidatos (com os subdomínios do crt.sh)...')
        col = filtra_dns(col, a.trabalhadores_dns)
    else:
        estados['crtsh'] = 'pulada (use --crtsh)'
    grava(col, a.saida, saida_desc)
    resumo(col, estados, a.saida, saida_desc)


if __name__ == '__main__':
    sys.exit(main())

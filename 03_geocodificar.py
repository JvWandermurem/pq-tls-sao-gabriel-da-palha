"""Passo 3: coordenadas aproximadas de cada estabelecimento (Nominatim / OpenStreetMap).

O endereço vem do CNPJ (passo 1). São Gabriel da Palha tem um único CEP geral (29780-000), então o CEP não
ajuda: a busca é por logradouro. Para fazer poucas consultas:
  1. normaliza o logradouro (abreviações da Receita: R -> Rua, AV -> Avenida, DR -> Doutor...);
  2. "endereco": rua + número, só para quem tem domínio em dados/dominios.csv (nunca para MEI/empresário
     individual, natureza 2135, cujo endereço costuma ser a casa do dono);
  3. "rua": cada logradouro distinto é consultado UMA vez; entre os resultados, fica o do bairro certo;
  4. "bairro": centro do bairro (ou da localidade rural: córrego, distrito...);
  5. "municipio": centro da sede do município.
Endereços rurais (CORREGO, FAZENDA, SITIO, ZONA RURAL, KM, RODOVIA...) vão direto para bairro/município.
Resultados fora do retângulo do município são rejeitados.

Política de uso do Nominatim (https://operations.osmfoundation.org/policies/nominatim/): no máximo 1 consulta
por segundo, User-Agent que identifica o projeto e cache permanente (dados/geocache.json): nada é perguntado
duas vezes, nem entre execuções. Respostas vazias também ficam no cache; erros de rede não.

Saída:
  dados/geo_estabelecimentos.json   {cnpj: {lat, lon, endereco, bairro, precisao}}
  dados/geo_entidades.json          {categoria: {...}} endereços conhecidos de órgãos sem CNPJ (ex.: Prefeitura)

Uso:
  python 03_geocodificar.py                        # todos os estabelecimentos
  python 03_geocodificar.py --so-com-dominio       # só os que têm domínio (rápido)
  python 03_geocodificar.py --limite 30            # teste: 30 estabelecimentos (os com domínio primeiro)
"""
import argparse, csv, glob, json, os, re, sys, time, unicodedata
from collections import Counter

import requests
try:
    import truststore; truststore.inject_into_ssl()      # usa o repositório de certificados do sistema
except ImportError:
    pass

AQUI = os.path.dirname(os.path.abspath(__file__))
URL = 'https://nominatim.openstreetmap.org/search'
UA = 'pesquisa-academica-pq-tls/0.1'                     # sem dados pessoais, como pede a política
INTERVALO = 1.1                                          # segundos entre consultas (política: no máximo 1/s)

CIDADE, ESTADO = 'São Gabriel da Palha', 'Espírito Santo'
CENTRO = (-19.0186, -40.5365)                            # sede do município
# Retângulo do município (relação OSM 1837825: lat -19.0602..-18.8475, lon -40.6562..-40.3729) + ~1 km de folga
BBOX = (-19.07, -18.837, -40.666, -40.363)              # lat_min, lat_max, lon_min, lon_max

# Órgãos que podem aparecer sem CNPJ em dados/dominios.csv (vindos de sementes.csv): endereço conferido à mão.
ENDERECOS_CONHECIDOS = {
    'prefeitura': {'logradouro': 'PRACA VICENTE GLAZAR', 'numero': '159', 'bairro': 'CENTRO'},
}

# Tipos de logradouro (abreviações da Receita e variações) -> forma por extenso
TIPOS = {
    'R': 'RUA', 'RUA': 'RUA', 'AV': 'AVENIDA', 'AVE': 'AVENIDA', 'AVEN': 'AVENIDA', 'AVENIDA': 'AVENIDA',
    'ROD': 'RODOVIA', 'RODOVIA': 'RODOVIA', 'TV': 'TRAVESSA', 'TR': 'TRAVESSA', 'TRAV': 'TRAVESSA',
    'TRAVESSA': 'TRAVESSA', 'PC': 'PRACA', 'PCA': 'PRACA', 'PRC': 'PRACA', 'PRACA': 'PRACA',
    'AL': 'ALAMEDA', 'ALAMEDA': 'ALAMEDA', 'EST': 'ESTRADA', 'ESTR': 'ESTRADA', 'ESTRADA': 'ESTRADA',
    'LG': 'LARGO', 'LGO': 'LARGO', 'LARGO': 'LARGO', 'BC': 'BECO', 'BECO': 'BECO', 'LD': 'LADEIRA',
    'LADEIRA': 'LADEIRA', 'VL': 'VILA', 'VILA': 'VILA', 'PQ': 'PARQUE', 'PARQUE': 'PARQUE',
    'COR': 'CORREGO', 'CORR': 'CORREGO', 'CRG': 'CORREGO', 'CORREGO': 'CORREGO', 'FAZ': 'FAZENDA',
    'FAZENDA': 'FAZENDA', 'SIT': 'SITIO', 'SITIO': 'SITIO', 'CHAC': 'CHACARA', 'CHACARA': 'CHACARA',
    'LOC': 'LOCALIDADE', 'LOCALIDADE': 'LOCALIDADE', 'DIST': 'DISTRITO', 'DISTRITO': 'DISTRITO',
    'COMUNIDADE': 'COMUNIDADE', 'ASSENTAMENTO': 'ASSENTAMENTO', 'ZONA': 'ZONA', 'AREA': 'AREA',
    'LINHA': 'LINHA', 'CONJ': 'CONJUNTO', 'CONJUNTO': 'CONJUNTO', 'LOT': 'LOTEAMENTO',
    'LOTEAMENTO': 'LOTEAMENTO', 'VIA': 'VIA', 'VIELA': 'VIELA', 'ESC': 'ESCADARIA', 'ESCADARIA': 'ESCADARIA',
}
# Títulos e abreviações comuns dentro do nome da rua
PALAVRAS = {
    'DR': 'DOUTOR', 'DRA': 'DOUTORA', 'PROF': 'PROFESSOR', 'PROFA': 'PROFESSORA', 'STA': 'SANTA',
    'STO': 'SANTO', 'S': 'SAO', 'SR': 'SENHOR', 'SRA': 'SENHORA', 'CEL': 'CORONEL', 'CAP': 'CAPITAO',
    'GOV': 'GOVERNADOR', 'PE': 'PADRE', 'PDE': 'PADRE', 'ENG': 'ENGENHEIRO', 'MAL': 'MARECHAL',
    'PRES': 'PRESIDENTE', 'VER': 'VEREADOR', 'DEP': 'DEPUTADO', 'SEN': 'SENADOR', 'GAL': 'GENERAL',
    'GEN': 'GENERAL', 'TEN': 'TENENTE', 'SGT': 'SARGENTO', 'MONS': 'MONSENHOR', 'D': 'DOM', 'FR': 'FREI',
    'IRM': 'IRMA', 'N': 'NOSSA', 'NSA': 'NOSSA', 'SRA.': 'SENHORA', 'NS': 'NOSSA SENHORA',
    'JD': 'JARDIM', 'JDM': 'JARDIM',
}
RURAIS = {'CORREGO', 'FAZENDA', 'SITIO', 'CHACARA', 'LOCALIDADE', 'DISTRITO', 'COMUNIDADE', 'ASSENTAMENTO',
          'ZONA', 'AREA', 'LINHA', 'RODOVIA'}
RURAL_RE = re.compile(r'\b(ZONA RURAL|AREA RURAL|INTERIOR|KM ?\d|CORREGO|FAZENDA|SITIO|CHACARA|ASSENTAMENTO)\b')
BAIRRO_GENERICO = {'', 'ZONA RURAL', 'AREA RURAL', 'INTERIOR', 'RURAL', 'SEDE', 'NAO INFORMADO', 'SEM BAIRRO',
                   'SAO GABRIEL DA PALHA', 'DISTRITO SEDE'}
# Lugares que servem como "bairro" (resultado de busca livre)
TIPOS_LUGAR = {'suburb', 'neighbourhood', 'quarter', 'city_district', 'village', 'hamlet', 'locality',
               'isolated_dwelling', 'farm', 'residential', 'allotments', 'city_block', 'district', 'square'}
TIPOS_GRANDES = {'municipality', 'town', 'city', 'county', 'state', 'region', 'country', 'state_district'}
MINUSCULAS = {'DE', 'DA', 'DO', 'DAS', 'DOS', 'E', 'EM', 'NA', 'NO'}


def sem_acento(s):
    s = unicodedata.normalize('NFKD', s or '')
    return ''.join(c for c in s if not unicodedata.combining(c))


def limpa(s):
    """Maiúsculas, sem acento e sem pontuação: 'R. Dr. José, 12' -> 'R DR JOSE 12'."""
    s = sem_acento(s).upper()
    s = re.sub(r'[^A-Z0-9/ ]', ' ', s)
    return re.sub(r'\s+', ' ', s).strip()


def titulo(s):
    """Rua De Exemplo -> Rua de Exemplo (só para exibição)."""
    ps = s.split()
    return ' '.join(p.lower() if i and p in MINUSCULAS else p if re.fullmatch(r'[IVX]+|BR|ES|\d+', p)
                    else p.capitalize() for i, p in enumerate(ps))


def normaliza_logradouro(texto):
    """Devolve (tipo, logradouro por extenso). Ex.: 'R DR JOAO SILVA' -> ('RUA', 'RUA DOUTOR JOAO SILVA')."""
    ps = limpa(texto).split()
    if not ps:
        return '', ''
    tipo = ''
    if ps[0] in TIPOS:
        tipo = TIPOS[ps.pop(0)]
        while ps and ps[0] in TIPOS and TIPOS[ps[0]] == tipo:   # 'RUA R JOSE', 'AVENIDA AV BRASIL'
            ps.pop(0)
    nome = []
    for i, p in enumerate(ps):
        # 'S', 'D' e 'N' só viram 'SAO', 'DOM' e 'NOSSA' quando vêm antes de outra palavra
        if p in ('S', 'D', 'N') and (i + 1 >= len(ps) or not ps[i + 1].isalpha()):
            nome.append(p)
        else:
            nome.append(PALAVRAS.get(p, p))
    if nome[:1] == ['NOSSA'] and nome[1:2] in (['SRA'], ['SR'], ['S']):
        nome[1] = 'SENHORA'
    return tipo, ' '.join(([tipo] if tipo else []) + nome).strip()


def numero_valido(n):
    n = limpa(n)
    if not n or n in ('SN', 'S/N', 'S N', '0', '00', '000', 'SEM NUMERO'):
        return ''
    m = re.match(r'(\d+)', n)
    return m.group(1) if m and int(m.group(1)) > 0 else ''


def dentro(lat, lon):
    return BBOX[0] <= lat <= BBOX[1] and BBOX[2] <= lon <= BBOX[3]


def tokens(s):
    return {t for t in limpa(s).split() if (len(t) > 2 or t.isdigit()) and t not in MINUSCULAS
            and t not in TIPOS.values()}


# ---------------------------------------------------------------- cliente do Nominatim com cache
class Nominatim:
    def __init__(self, cache_arq, max_consultas=None):
        self.arq = cache_arq
        self.cache = {}
        if os.path.exists(cache_arq):
            with open(cache_arq, encoding='utf-8') as f:
                self.cache = json.load(f)
        self.s = requests.Session()
        self.s.headers['User-Agent'] = UA
        self.s.headers['Accept-Language'] = 'pt-BR,pt'
        self.ultima = 0.0
        self.max = max_consultas
        self.consultas = self.do_cache = self.erros = self.pendentes = 0
        self.esgotado = False

    def salva(self):
        if not self.pendentes:
            return
        with open(self.arq + '.tmp', 'w', encoding='utf-8') as f:
            json.dump(self.cache, f, ensure_ascii=False, indent=0, sort_keys=True)
        os.replace(self.arq + '.tmp', self.arq)
        self.pendentes = 0

    def busca(self, **params):
        """Lista de resultados (já enxugados) ou None se não deu para perguntar (erro ou limite de consultas)."""
        params = {k: v for k, v in params.items() if v}
        params.update(format='jsonv2', countrycodes='br', addressdetails=1, limit=5)
        chave = json.dumps(params, ensure_ascii=False, sort_keys=True)
        if chave in self.cache:
            self.do_cache += 1
            return self.cache[chave]['r']
        if self.max is not None and self.consultas >= self.max:
            self.esgotado = True
            return None
        for tentativa in range(4):
            espera = self.ultima + INTERVALO - time.monotonic()
            if espera > 0:
                time.sleep(espera)
            self.ultima = time.monotonic()
            self.consultas += 1
            try:
                r = self.s.get(URL, params=params, timeout=30)
            except requests.RequestException as e:
                print(f'    [erro] {e.__class__.__name__}; tentando de novo', flush=True)
                time.sleep(5 * (tentativa + 1))
                continue
            if r.status_code in (429, 500, 502, 503, 504):
                print(f'    [aviso] Nominatim respondeu {r.status_code}; esperando', flush=True)
                time.sleep(30 * (tentativa + 1))
                continue
            if r.status_code != 200:
                print(f'    [erro] Nominatim respondeu {r.status_code} para {params}', flush=True)
                break
            res = [{k: x.get(k) for k in ('lat', 'lon', 'category', 'type', 'addresstype', 'name', 'display_name',
                                          'address', 'place_rank')} for x in r.json()]
            self.cache[chave] = {'em': time.strftime('%Y-%m-%d'), 'r': res}
            self.pendentes += 1
            if self.pendentes >= 10:
                self.salva()
            return res
        self.erros += 1
        return None


# ---------------------------------------------------------------- escolha do melhor resultado
def bairro_do_resultado(x):
    a = x.get('address') or {}
    return {limpa(a[k]) for k in ('suburb', 'neighbourhood', 'quarter', 'city_district', 'village', 'hamlet')
            if a.get(k)}


def escolhe_rua(res, logradouro, bairro):
    """Resultado de rua dentro do município cujo nome bate com o pedido; prefere o do bairro informado."""
    pedido = tokens(logradouro)
    bons = []
    for x in res or []:
        lat, lon = float(x['lat']), float(x['lon'])
        if not dentro(lat, lon) or x.get('addresstype') in TIPOS_GRANDES:
            continue
        a = x.get('address') or {}
        nome = x.get('name') or a.get('road') or a.get('pedestrian') or a.get('square') or ''
        achado = tokens(nome)
        if pedido and len(pedido & achado) * 2 < len(pedido):
            continue                                     # o Nominatim achou outra rua
        bons.append(x)
    if not bons:
        return None
    b = limpa(bairro)
    return next((x for x in bons if b and b in bairro_do_resultado(x)), bons[0])


def escolhe_numero(res, logradouro, numero):
    for x in res or []:
        a = x.get('address') or {}
        if a.get('house_number') and numero_valido(a['house_number']) == numero \
                and escolhe_rua([x], logradouro, '') is not None:
            return x
    return None


def escolhe_lugar(res, nome):
    pedido = tokens(nome)
    for x in res or []:
        lat, lon = float(x['lat']), float(x['lon'])
        if not dentro(lat, lon) or x.get('addresstype') in TIPOS_GRANDES:
            continue
        if x.get('addresstype') not in TIPOS_LUGAR and x.get('category') not in ('place', 'boundary', 'landuse'):
            continue
        if pedido and len(pedido & tokens(x.get('name') or '')) * 2 < len(pedido):
            continue
        return x
    return None


# ---------------------------------------------------------------- geocodificação de um endereço
def geocodifica(nom, logradouro_bruto, numero_bruto, bairro_bruto, tenta_numero):
    tipo, logradouro = normaliza_logradouro(logradouro_bruto)
    bairro = limpa(bairro_bruto)
    numero = numero_valido(numero_bruto)
    rural = tipo in RURAIS or bool(RURAL_RE.search(logradouro)) or bool(RURAL_RE.search(bairro))
    endereco = titulo(logradouro) + (f', {numero}' if numero else '') if logradouro else None
    base = {'endereco': endereco, 'bairro': titulo(bairro) if bairro else None}

    def ponto(x, precisao):
        p = {'lat': round(float(x['lat']), 6), 'lon': round(float(x['lon']), 6), **base, 'precisao': precisao}
        if precisao in ('endereco', 'rua'):              # nome da rua como está no OSM (com acentos)
            a = x.get('address') or {}
            nome = a.get('road') or a.get('pedestrian') or a.get('square') or x.get('name')
            if nome:
                p['endereco'] = nome + (f', {numero}' if numero else '')
        return p

    if logradouro and not rural:
        if tenta_numero and numero:
            x = escolhe_numero(nom.busca(street=f'{numero} {logradouro}', city=CIDADE, state=ESTADO),
                               logradouro, numero)
            if x:
                return ponto(x, 'endereco')
        x = escolhe_rua(nom.busca(street=logradouro, city=CIDADE, state=ESTADO), logradouro, bairro)
        if not x:
            # A busca estruturada só acha vias (highway); praças mapeadas como parque e nomes um pouco
            # diferentes aparecem na busca livre, filtrada pelo mesmo teste de nome e de retângulo.
            x = escolhe_rua(nom.busca(q=f'{titulo(logradouro)}, {CIDADE}, {ESTADO}'), logradouro, bairro)
        if x:
            return ponto(x, 'rua')

    # Bairro, ou a localidade rural que aparece no logradouro (Córrego Tal, Distrito Tal...)
    lugares = []
    if bairro not in BAIRRO_GENERICO:
        lugares.append(bairro)
    if rural and tipo in ('CORREGO', 'LOCALIDADE', 'DISTRITO', 'COMUNIDADE', 'ASSENTAMENTO', 'LINHA'):
        lugares.append(re.sub(r'\bKM ?\d.*$', '', logradouro).strip())
    for lugar in dict.fromkeys(l for l in lugares if l):
        x = escolhe_lugar(nom.busca(q=f'{titulo(lugar)}, {CIDADE}, {ESTADO}'), lugar)
        if x:
            return ponto(x, 'bairro')
    return {'lat': CENTRO[0], 'lon': CENTRO[1], **base, 'precisao': 'municipio'}


# ---------------------------------------------------------------- entradas
def carrega_estabelecimentos(caminhos):
    """Lê o CSV do passo 1; aceita também os caches brutos dados/filtrado/<mes>/Estabelecimentos*.csv."""
    linhas = []
    for c in caminhos:
        with open(c, encoding='utf-8', newline='') as f:
            for l in csv.DictReader(f):
                if 'cnpj_basico' in l:                   # formato bruto da Receita
                    l = {'cnpj': l['cnpj_basico'] + l['cnpj_ordem'] + l['cnpj_dv'],
                         'logradouro': ' '.join(x for x in (l['tipo_logradouro'], l['logradouro']) if x),
                         'numero': l['numero'], 'bairro': l['bairro'], 'cep': l['cep'], 'natureza_juridica': ''}
                linhas.append(l)
    return linhas


def carrega_dominios(caminho):
    if not os.path.exists(caminho):
        print(f'  [aviso] {caminho} não existe (o passo 2 rodou?); ninguém terá busca por número')
        return set()
    with open(caminho, encoding='utf-8', newline='') as f:
        return {c for l in csv.DictReader(f) for c in re.split(r'[|;, ]+', l.get('cnpj') or '')
                if re.fullmatch(r'\d{14}', c)}


def grava_json(caminho, dados):
    with open(caminho + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(dados, f, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(caminho + '.tmp', caminho)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cnpj', nargs='+', help='CSV(s) do passo 1 (padrão: dados/cnpj_sao_gabriel_da_palha.csv; '
                                              'se não existir, usa os caches dados/filtrado/*/Estabelecimentos*.csv)')
    ap.add_argument('--dominios', default=os.path.join(AQUI, 'dados', 'dominios.csv'))
    ap.add_argument('--cache', default=os.path.join(AQUI, 'dados', 'geocache.json'))
    ap.add_argument('--saida', default=os.path.join(AQUI, 'dados', 'geo_estabelecimentos.json'))
    ap.add_argument('--saida-entidades', default=os.path.join(AQUI, 'dados', 'geo_entidades.json'))
    ap.add_argument('--limite', type=int, help='geocodifica só os N primeiros estabelecimentos (com domínio primeiro)')
    ap.add_argument('--so-com-dominio', action='store_true', help='só estabelecimentos com domínio em dominios.csv')
    ap.add_argument('--max-consultas', type=int, help='teto de consultas novas ao Nominatim nesta execução')
    a = ap.parse_args()

    caminhos = a.cnpj or [os.path.join(AQUI, 'dados', 'cnpj_sao_gabriel_da_palha.csv')]
    caminhos = [c for p in caminhos for c in (sorted(glob.glob(p)) or [p])]
    if not all(os.path.exists(c) for c in caminhos):
        brutos = sorted(glob.glob(os.path.join(AQUI, 'dados', 'filtrado', '*', 'Estabelecimentos*.csv')))
        if a.cnpj or not brutos:
            print(f'[erro] não achei {", ".join(c for c in caminhos if not os.path.exists(c))}; rode o passo 1 antes')
            return 1
        print(f'  [aviso] CSV do passo 1 ainda não existe; usando {len(brutos)} cache(s) bruto(s) de dados/filtrado/ '
              '(sem natureza jurídica: MEIs não são identificados)')
        caminhos = brutos
    ests = carrega_estabelecimentos(caminhos)
    com_dominio = carrega_dominios(a.dominios)
    print(f'{len(ests)} estabelecimentos, {len(com_dominio)} CNPJs com domínio')

    ceps = Counter(re.sub(r'\D', '', e.get('cep') or '') for e in ests)
    print('CEPs mais comuns: ' + ', '.join(f'{c or "vazio"} ({n})' for c, n in ceps.most_common(5)))

    if a.so_com_dominio:
        ests = [e for e in ests if e['cnpj'] in com_dominio]
    ests.sort(key=lambda e: e['cnpj'] not in com_dominio)       # quem tem domínio primeiro
    if a.limite is not None:
        ests = ests[:a.limite]
    parcial = a.so_com_dominio or a.limite is not None

    os.makedirs(os.path.dirname(os.path.abspath(a.saida)), exist_ok=True)
    nom = Nominatim(a.cache, a.max_consultas)
    geo = {}
    if parcial and os.path.exists(a.saida):                     # execução parcial: atualiza o que já existe
        with open(a.saida, encoding='utf-8') as f:
            geo = json.load(f)
    t0 = time.time()
    try:
        # Órgãos conhecidos sem CNPJ (poucas consultas, sempre feitas)
        entidades = {cat: geocodifica(nom, e['logradouro'], e['numero'], e['bairro'], True)
                     for cat, e in ENDERECOS_CONHECIDOS.items()}
        grava_json(a.saida_entidades, entidades)
        for i, e in enumerate(ests, 1):
            mei = (e.get('natureza_juridica') or '') == '2135'
            geo[e['cnpj']] = geocodifica(nom, e.get('logradouro') or '', e.get('numero') or '', e.get('bairro') or '',
                                         e['cnpj'] in com_dominio and not mei)
            if i % 100 == 0 or i == len(ests):
                print(f'  {i}/{len(ests)} ({nom.consultas} consultas, {nom.do_cache} do cache, '
                      f'{time.time() - t0:.0f}s)', flush=True)
    finally:
        nom.salva()                                      # também em Ctrl+C: o que já foi perguntado não se perde
    grava_json(a.saida, geo)

    print(f'\n{len(geo)} estabelecimentos gravados em {a.saida}' + (' (atualização parcial)' if parcial else ''))
    print(f'Entidades conhecidas em {a.saida_entidades}: ' +
          ', '.join(f'{k} ({v["precisao"]})' for k, v in entidades.items()))
    print(f'Nominatim: {nom.consultas} consultas novas, {nom.do_cache} respostas do cache, {nom.erros} falhas')
    if nom.esgotado:
        print(f'  [aviso] teto de --max-consultas atingido: parte dos pontos caiu para bairro/município')
    feitos = Counter(geo[e['cnpj']]['precisao'] for e in ests)
    print('Precisão (estabelecimentos desta execução):')
    for p in ('endereco', 'rua', 'bairro', 'municipio'):
        print(f'  {p:10s} {feitos.get(p, 0):6d}  ({100 * feitos.get(p, 0) / max(len(ests), 1):.1f}%)')
    dom = Counter(geo[e['cnpj']]['precisao'] for e in ests if e['cnpj'] in com_dominio)
    if dom:
        print('  com domínio: ' + ', '.join(f'{p} {n}' for p, n in dom.most_common()))


if __name__ == '__main__':
    sys.exit(main())

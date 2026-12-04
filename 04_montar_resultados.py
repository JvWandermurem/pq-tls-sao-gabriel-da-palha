"""Passo 4: junta varredura TLS, CNPJ e coordenadas nos JSONs que a visualização publica.

Entradas (qualquer uma pode faltar: o enriquecimento correspondente é pulado com um aviso):
  dados/resultados_scan_enriquecido.json  passo 5 (validação + enriquecimento); preferido quando existe
  dados/resultados_scan.json          saída do pqscan, usada se o passo 5 não rodou (campos desconhecidos são
                                      repassados sem mudança, inclusive `validacao` e `enriquecimento`)
  dados/cnpj_sao_gabriel_da_palha.csv passo 1
  dados/dominios.csv                  passo 2 (CNPJs com domínio, para o mapa de empresas)
  dados/geo_estabelecimentos.json     passo 3 (coordenadas por CNPJ)
  dados/geo_entidades.json            passo 3 (órgãos conhecidos sem CNPJ, por categoria)

Saídas:
  visualizacao/public/resultados.json e dados/resultados.json
      o JSON do scanner com, por domínio: entidade (razão social), nome_fantasia e localizacao
      {lat, lon, endereco, bairro, precisao}.
  visualizacao/public/empresas_mapa.json
      {gerado_em, total, pontos: [{lat, lon, setor, cnae_secao, tem_site, precisao}]} com TODOS os
      estabelecimentos ativos, sem nome nem CNPJ.

PRIVACIDADE: estes arquivos vão para um repositório público.
  - nunca sai e-mail nem telefone do CNPJ;
  - MEI/empresário individual (natureza 2135): a razão social costuma ser "NOME DO DONO + CPF". Sai o nome
    fantasia quando existe; senão a razão social sem o CPF. O endereço sai sem número;
  - qualquer sequência com cara de CPF (11 dígitos) é apagada dos nomes;
  - `validacao` e `enriquecimento` (passo 5) passam pela mesma varredura de e-mails e CPF; do InternetDB só saem
    contagens (listas de CVE, CPE e hostnames ficam em dados/internetdb_privado.json, que não é publicado);
  - no mapa de empresas, pontos aproximados (rua/bairro/município) ganham um deslocamento determinístico de
    15 a 40 m (derivado do hash do CNPJ), para não empilhar e para não exigir o CNPJ no front-end.

Uso:
  python 04_montar_resultados.py
  python 04_montar_resultados.py --scan outro_scan.json --saida-publica /tmp/resultados.json
"""
import argparse, csv, hashlib, json, math, os, re, sys, time
from collections import Counter

AQUI = os.path.dirname(os.path.abspath(__file__))
DADOS = os.path.join(AQUI, 'dados')
PUBLICO = os.path.join(AQUI, 'visualizacao', 'public')
CENTRO = (-19.0186, -40.5365)                            # sede de São Gabriel da Palha
MEI = '2135'                                             # natureza jurídica: Empresário (Individual), inclui MEI

# CNAE 2.3 (IBGE/CONCLA): divisão (2 primeiros dígitos) -> seção
SECOES = [(1, 3, 'A'), (5, 9, 'B'), (10, 33, 'C'), (35, 35, 'D'), (36, 39, 'E'), (41, 43, 'F'), (45, 47, 'G'),
          (49, 53, 'H'), (55, 56, 'I'), (58, 63, 'J'), (64, 66, 'K'), (68, 68, 'L'), (69, 75, 'M'), (77, 82, 'N'),
          (84, 84, 'O'), (85, 85, 'P'), (86, 88, 'Q'), (90, 93, 'R'), (94, 96, 'S'), (97, 97, 'T'), (99, 99, 'U')]

CPF_RE = re.compile(r'(?<![\d./-])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d/-])')
RAIZ_MEI_RE = re.compile(r'^\s*\d{2}\.?\d{3}\.?\d{3}\s+')     # '12.345.678 NOME' (raiz do CNPJ no início)
EMAIL_RE = re.compile(r'[\w.+-]+@[\w-]+(\.[\w-]+)+')
CAMPOS_PROIBIDOS = {'email', 'emails', 'telefone', 'telefones', 'telefone1', 'telefone2', 'ddd1', 'ddd2', 'fax',
                    'ddd_fax', 'cpf'}


def secao_cnae(cnae):
    d = re.sub(r'\D', '', cnae or '')
    if len(d) < 2:
        return None
    div = int(d[:2])
    return next((s for a, b, s in SECOES if a <= div <= b), None)


def sem_cpf(nome):
    """Apaga CPF (com ou sem pontuação) e arruma espaços/pontuação que sobram."""
    if not nome:
        return nome
    s = CPF_RE.sub(' ', nome)
    s = re.sub(r'\s+', ' ', s).strip(' -–,;/')
    return s or None


def nome_publico(c):
    """(entidade, nome_fantasia) prontos para publicar, a partir da linha do CNPJ."""
    rs = sem_cpf((c.get('razao_social') or '').strip())
    nf = sem_cpf((c.get('nome_fantasia') or '').strip()) or None
    if (c.get('natureza_juridica') or '') == MEI:
        rs = sem_cpf(RAIZ_MEI_RE.sub('', rs or '')) if rs else rs
        entidade = nf or rs
        return entidade, None                            # MEI: só um nome, sem repetir
    if nf and rs and nf.upper() == rs.upper():
        nf = None
    return rs or nf, nf


def mascara_emails(v):
    """Varredura de segurança: tira campos proibidos e mascara e-mails em qualquer texto do CNPJ/sementes."""
    if isinstance(v, dict):
        return {k: mascara_emails(x) for k, x in v.items() if k.lower() not in CAMPOS_PROIBIDOS}
    if isinstance(v, list):
        return [mascara_emails(x) for x in v]
    if isinstance(v, str):
        return EMAIL_RE.sub('[e-mail removido]', v)
    return v


PRIVADO_INTERNETDB = {'vulns', 'cves', 'cpes', 'hostnames', 'ips'}   # só em dados/internetdb_privado.json


def sem_cpf_em_tudo(v):
    if isinstance(v, dict):
        return {k: sem_cpf_em_tudo(x) for k, x in v.items()}
    if isinstance(v, list):
        return [sem_cpf_em_tudo(x) for x in v]
    if isinstance(v, str):
        return CPF_RE.sub('[CPF removido]', v)
    return v


def limpa_passo5(d):
    """Validação e enriquecimento do passo 5: repassados, com as mesmas regras de privacidade dos nomes."""
    for k in ('validacao', 'enriquecimento'):
        if d.get(k) is not None:
            d[k] = sem_cpf_em_tudo(mascara_emails(d[k]))
    idb = (d.get('enriquecimento') or {}).get('internetdb')
    if isinstance(idb, dict):
        for k in PRIVADO_INTERNETDB & set(idb):
            del idb[k]


def desloca(chave, lat, lon, minimo=15.0, maximo=40.0):
    """Deslocamento determinístico (mesma chave -> mesmo ponto) entre `minimo` e `maximo` metros."""
    h = hashlib.sha256(chave.encode()).digest()
    u1, u2 = int.from_bytes(h[:8], 'big') / 2 ** 64, int.from_bytes(h[8:16], 'big') / 2 ** 64
    d, ang = minimo + (maximo - minimo) * u1, 2 * math.pi * u2
    return (lat + d * math.cos(ang) / 111_320,
            lon + d * math.sin(ang) / (111_320 * math.cos(math.radians(lat))))


def primeiro_cnpj(v):
    """O passo 2 grava um CNPJ por domínio, mas aceita listas ('a|b', 'a;b', 'a, b'): fica com o primeiro."""
    for c in re.split(r'[|;,\s]+', str(v or '')):
        c = re.sub(r'\D', '', c)
        if len(c) == 14:
            return c
    return None


# ---------------------------------------------------------------- leitura tolerante
def le_json(caminho, o_que):
    if not os.path.exists(caminho):
        print(f'  [aviso] {caminho} não existe; {o_que}')
        return None
    with open(caminho, encoding='utf-8') as f:
        return json.load(f)


def le_csv(caminho, o_que):
    if not os.path.exists(caminho):
        print(f'  [aviso] {caminho} não existe; {o_que}')
        return None
    with open(caminho, encoding='utf-8', newline='') as f:
        return list(csv.DictReader(l for l in f if not l.lstrip().startswith('#')))


def grava_json(caminho, dados, indent=1):
    os.makedirs(os.path.dirname(os.path.abspath(caminho)), exist_ok=True)
    with open(caminho + '.tmp', 'w', encoding='utf-8') as f:
        json.dump(dados, f, ensure_ascii=False, indent=indent, separators=None if indent else (',', ':'))
    os.replace(caminho + '.tmp', caminho)


# ---------------------------------------------------------------- resultados por domínio
def localizacao(geo_c, natureza, categoria, dominio, entidades):
    if geo_c:
        loc = {k: geo_c.get(k) for k in ('lat', 'lon', 'endereco', 'bairro', 'precisao')}
        if not natureza or natureza == MEI:
            # endereço de MEI costuma ser a casa do dono: sem número e nunca no ponto exato (natureza
            # desconhecida, por faltar o CSV do CNPJ, recebe o mesmo cuidado)
            if loc['endereco']:
                loc['endereco'] = re.sub(r',\s*\d+\w*\s*$', '', loc['endereco'])
            if loc['precisao'] == 'endereco':
                loc['lat'], loc['lon'] = desloca('mei:' + dominio, loc['lat'], loc['lon'])
                loc['precisao'] = 'rua'
        return loc
    if categoria and categoria in entidades:
        return {k: entidades[categoria].get(k) for k in ('lat', 'lon', 'endereco', 'bairro', 'precisao')}
    return {'lat': CENTRO[0], 'lon': CENTRO[1], 'endereco': None, 'bairro': None, 'precisao': 'municipio'}


def monta_resultados(scan, cnpjs, dominios_csv, geo, entidades):
    por_dominio = {l['dominio'].strip().lower(): l for l in dominios_csv or []}
    raiz_matriz = {}
    for c, l in (cnpjs or {}).items():
        if l.get('matriz_filial') == 'matriz' or c[:8] not in raiz_matriz:
            raiz_matriz[c[:8]] = c
    cont = Counter()
    for d in scan.get('dominios', []):
        dom = (d.get('dominio') or '').lower()
        linha_dom = por_dominio.get(dom) or por_dominio.get(dom.removeprefix('www.')) or {}
        cnpj = primeiro_cnpj(d.get('cnpj')) or primeiro_cnpj(linha_dom.get('cnpj'))
        c = None
        if cnpj and cnpjs is not None:
            c = cnpjs.get(cnpj) or cnpjs.get(raiz_matriz.get(cnpj[:8], ''))
        if c:
            d['entidade'], d['nome_fantasia'] = nome_publico(c)
            cont['nome_do_cnpj'] += 1
        else:
            d['entidade'] = sem_cpf(d.get('entidade') or linha_dom.get('entidade') or '') or None
            d.setdefault('nome_fantasia', None)
            d['nome_fantasia'] = sem_cpf(d['nome_fantasia']) if d['nome_fantasia'] else None
        if cnpj is not None and d.get('cnpj') and d['cnpj'] != cnpj:
            d['cnpj'] = cnpj                             # vários CNPJs juntos: fica o primeiro
        geo_c = (geo or {}).get(cnpj) if cnpj else None
        if geo_c is None and c is not None and geo:
            geo_c = geo.get(c.get('cnpj'))
        d['localizacao'] = localizacao(geo_c, (c or {}).get('natureza_juridica'), d.get('categoria'), dom,
                                       entidades or {})
        cont['loc_' + d['localizacao']['precisao']] += 1
    return cont


# ---------------------------------------------------------------- mapa de todas as empresas
def monta_mapa(linhas, geo, cnpjs_com_site):
    raizes_com_site = {c[:8] for c in cnpjs_com_site}
    pontos, sem_geo = [], 0
    for l in linhas:
        c = re.sub(r'\D', '', l.get('cnpj') or '')
        g = (geo or {}).get(c)
        if g is None:
            sem_geo += 1
            g = {'lat': CENTRO[0], 'lon': CENTRO[1], 'precisao': 'municipio'}
        lat, lon, precisao = g['lat'], g['lon'], g['precisao']
        if precisao != 'endereco' or (l.get('natureza_juridica') or '') == MEI:
            lat, lon = desloca(c, lat, lon)
        pontos.append({'lat': round(lat, 5), 'lon': round(lon, 5), 'setor': l.get('setor') or 'outro',
                       'cnae_secao': secao_cnae(l.get('cnae_principal')),
                       'tem_site': c in cnpjs_com_site or c[:8] in raizes_com_site,
                       'precisao': precisao})
    # ordem sem relação com o CNPJ
    pontos.sort(key=lambda p: (p['setor'], p['cnae_secao'] or '', p['lat'], p['lon']))
    return pontos, sem_geo


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--scan', help='padrão: dados/resultados_scan_enriquecido.json (passo 5) ou, se não existir, '
                                   'dados/resultados_scan.json')
    ap.add_argument('--cnpj', default=os.path.join(DADOS, 'cnpj_sao_gabriel_da_palha.csv'))
    ap.add_argument('--dominios', default=os.path.join(DADOS, 'dominios.csv'))
    ap.add_argument('--geo', default=os.path.join(DADOS, 'geo_estabelecimentos.json'))
    ap.add_argument('--geo-entidades', default=os.path.join(DADOS, 'geo_entidades.json'))
    ap.add_argument('--saida-publica', default=os.path.join(PUBLICO, 'resultados.json'))
    ap.add_argument('--saida-dados', default=os.path.join(DADOS, 'resultados.json'))
    ap.add_argument('--saida-mapa', default=os.path.join(PUBLICO, 'empresas_mapa.json'))
    a = ap.parse_args()
    if a.scan is None:
        bruto = os.path.join(DADOS, 'resultados_scan.json')
        enriquecido = os.path.join(DADOS, 'resultados_scan_enriquecido.json')
        if os.path.exists(enriquecido):
            a.scan = enriquecido
            print(f'Varredura: {enriquecido} (com validação e enriquecimento do passo 5)')
            if os.path.exists(bruto) and os.path.getmtime(bruto) > os.path.getmtime(enriquecido):
                print('  [aviso] resultados_scan.json é mais novo que o enriquecido: rode o passo 5 de novo')
        else:
            a.scan = bruto
            print(f'Varredura: {bruto} (sem o passo 5: domínios sem validação nem enriquecimento)')

    scan = le_json(a.scan, 'sem varredura, resultados.json não será gerado')
    linhas = le_csv(a.cnpj, 'sem nomes do CNPJ e sem mapa de empresas')
    dominios_csv = le_csv(a.dominios, 'tem_site virá só da varredura')
    geo = le_json(a.geo, 'domínios e empresas ficam no centro do município')
    entidades = le_json(a.geo_entidades, 'órgãos sem CNPJ ficam no centro do município')
    cnpjs = {re.sub(r'\D', '', l['cnpj']): l for l in linhas} if linhas is not None else None

    if scan is not None:
        cont = monta_resultados(scan, cnpjs, dominios_csv, geo, entidades)
        scan['montado_em'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        # Nomes vindos do CNPJ passam pela varredura de e-mails. No `passivo`, o DMARC traz endereços de relatório
        # (rua=/ruf=mailto:...): o repositório é público, então eles também são mascarados; a política (p=) fica.
        for d in scan.get('dominios', []):
            for k in ('entidade', 'nome_fantasia'):
                d[k] = mascara_emails(d.get(k))
            dns = ((d.get('passivo') or {}).get('dns') or {})
            if dns.get('dmarc'):
                dns['dmarc'] = re.sub(r'mailto:[^,;\s]+', 'mailto:[omitido]', dns['dmarc'])
            for k in list(d):
                if k.lower() in CAMPOS_PROIBIDOS:
                    del d[k]
            limpa_passo5(d)
        for saida in (a.saida_publica, a.saida_dados):
            grava_json(saida, scan)
        print(f'{len(scan.get("dominios", []))} domínios gravados em {a.saida_publica} e {a.saida_dados}')
        print(f'  nome vindo do CNPJ: {cont["nome_do_cnpj"]}; localização: ' +
              ', '.join(f'{k[4:]} {v}' for k, v in sorted(cont.items()) if k.startswith('loc_')))

    if linhas is not None:
        com_site = {c for l in dominios_csv or [] for c in re.split(r'[|;,\s]+', l.get('cnpj') or '')
                     if re.fullmatch(r'\d{14}', c)}
        if not dominios_csv and scan is not None:
            com_site |= {c for d in scan.get('dominios', []) if (c := primeiro_cnpj(d.get('cnpj')))}
        pontos, sem_geo = monta_mapa(linhas, geo, com_site)
        grava_json(a.saida_mapa, {'gerado_em': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                                  'total': len(pontos), 'pontos': pontos}, indent=None)
        print(f'{len(pontos)} pontos gravados em {a.saida_mapa} ({sum(p["tem_site"] for p in pontos)} com site)')
        print('  precisão: ' + ', '.join(f'{k} {v}' for k, v in Counter(p['precisao'] for p in pontos).most_common()))
        if sem_geo:
            print(f'  [aviso] {sem_geo} estabelecimentos sem coordenada (rode o passo 3): ficaram no centro')
        sem_secao = sum(p['cnae_secao'] is None for p in pontos)
        if sem_secao:
            print(f'  [aviso] {sem_secao} estabelecimentos sem seção CNAE reconhecida')
    return 0 if (scan is not None or linhas is not None) else 1


if __name__ == '__main__':
    sys.exit(main())

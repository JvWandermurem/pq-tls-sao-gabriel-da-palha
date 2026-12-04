"""Passo 1: empresas e órgãos de um município a partir dos dados abertos do CNPJ (Receita Federal).

A Receita publica todo mês a base do CNPJ num compartilhamento WebDAV público. O script:
  1. baixa os arquivos Estabelecimentos*.zip em pedaços (Range), com poucas conexões e retomada;
  2. filtra os estabelecimentos ATIVOS do município (código TOM da Receita, não o do IBGE);
  3. baixa Empresas*.zip e junta razão social e natureza jurídica (pública ou privada);
  4. grava dados/cnpj_<municipio>.csv e apaga os zips (a não ser com --manter-zips).

O e-mail cadastrado no CNPJ é a pista principal para o domínio da empresa: contato@empresa.com.br
indica o domínio empresa.com.br. Provedores de e-mail gratuitos são descartados depois, no passo 2.

Uso:
  python 01_cnpj_municipio.py                       # São Gabriel da Palha (TOM 5693), base mais recente
  python 01_cnpj_municipio.py --mes 2026-11 --conexoes 4
"""
import argparse, csv, io, os, re, sys, threading, time, zipfile
from concurrent.futures import ThreadPoolExecutor

import requests
try:
    import truststore; truststore.inject_into_ssl()      # usa o repositório de certificados do sistema
except ImportError:
    pass

BASE = 'https://arquivos.receitafederal.gov.br/public.php/webdav/'
TOKEN = 'YggdBLfdninEJX9'                                 # token público do compartilhamento da Receita
AQUI = os.path.dirname(os.path.abspath(__file__))
PEDACO = 8 * 1024 * 1024

# Layout de Estabelecimentos (sem cabeçalho, separador ';', latin-1)
EST = ['cnpj_basico', 'cnpj_ordem', 'cnpj_dv', 'matriz_filial', 'nome_fantasia', 'situacao', 'data_situacao',
       'motivo', 'cidade_exterior', 'pais', 'inicio_atividade', 'cnae_principal', 'cnae_secundaria',
       'tipo_logradouro', 'logradouro', 'numero', 'complemento', 'bairro', 'cep', 'uf', 'municipio',
       'ddd1', 'telefone1', 'ddd2', 'telefone2', 'ddd_fax', 'fax', 'email', 'situacao_especial', 'data_sit_especial']
EMP = ['cnpj_basico', 'razao_social', 'natureza_juridica', 'qualificacao_responsavel', 'capital_social',
       'porte', 'ente_federativo']


def sessao():
    s = requests.Session()
    s.auth = (TOKEN, '')
    s.headers['User-Agent'] = 'pesquisa-academica-pq-tls/0.1'
    return s


def lista(s, caminho=''):
    r = s.request('PROPFIND', BASE + caminho, headers={'Depth': '1'}, timeout=120)
    r.raise_for_status()
    itens = re.findall(r'<d:href>/public\.php/webdav/([^<]*)</d:href>.*?(?:<d:getcontentlength>(\d+)|</d:response>)',
                       r.text, re.S)
    return [(h, int(n) if n else None) for h, n in itens if h != caminho]


def baixa(s, caminho, tamanho, destino, conexoes):
    """Download em pedaços com Range; cada pedaço vira um arquivo .partN até o fim, para retomar se cair."""
    if os.path.exists(destino) and os.path.getsize(destino) == tamanho:
        return
    pasta = destino + '.partes'
    os.makedirs(pasta, exist_ok=True)
    n = (tamanho + PEDACO - 1) // PEDACO
    feitos = [0]
    trava = threading.Lock()
    t0 = time.time()

    def um(i):
        arq = os.path.join(pasta, f'{i:06d}')
        ini, fim = i * PEDACO, min(tamanho, (i + 1) * PEDACO) - 1
        if not (os.path.exists(arq) and os.path.getsize(arq) == fim - ini + 1):
            for tentativa in range(6):
                try:
                    r = s.get(BASE + caminho, headers={'Range': f'bytes={ini}-{fim}'}, timeout=300)
                    if r.status_code == 206 and len(r.content) == fim - ini + 1:
                        open(arq, 'wb').write(r.content)
                        break
                except requests.RequestException:
                    pass
                time.sleep(5 * (tentativa + 1))
            else:
                raise RuntimeError(f'falhou o pedaço {i} de {caminho}')
        with trava:
            feitos[0] += 1
            if feitos[0] % 20 == 0 or feitos[0] == n:
                mb = feitos[0] * PEDACO / 1e6
                print(f'    {caminho}: {feitos[0]}/{n} pedaços ({mb / max(time.time() - t0, 1):.1f} MB/s)', flush=True)

    with ThreadPoolExecutor(conexoes) as ex:
        list(ex.map(um, range(n)))
    with open(destino + '.tmp', 'wb') as out:
        for i in range(n):
            with open(os.path.join(pasta, f'{i:06d}'), 'rb') as f:
                out.write(f.read())
    os.replace(destino + '.tmp', destino)
    for f in os.listdir(pasta):
        os.remove(os.path.join(pasta, f))
    os.rmdir(pasta)


def linhas_zip(arquivo):
    with zipfile.ZipFile(arquivo) as z:
        for nome in z.namelist():
            with z.open(nome) as f:
                yield from csv.reader(io.TextIOWrapper(f, encoding='latin-1', newline=''), delimiter=';')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--municipio-tom', default='5693', help='código TOM da Receita (5693 = São Gabriel da Palha)')
    ap.add_argument('--uf', default='ES')
    ap.add_argument('--nome', default='sao_gabriel_da_palha')
    ap.add_argument('--mes', help='pasta da base, ex. 2026-11 (padrão: a mais recente)')
    ap.add_argument('--conexoes', type=int, default=4, help='conexões paralelas; não exagere, o servidor é público')
    ap.add_argument('--incluir-inativos', action='store_true')
    ap.add_argument('--manter-zips', action='store_true')
    a = ap.parse_args()

    s = sessao()
    meses = sorted(h.strip('/') for h, n in lista(s) if re.fullmatch(r'\d{4}-\d{2}/', h))
    mes = a.mes or meses[-1]
    arquivos = {h.split('/')[-1]: n for h, n in lista(s, mes + '/')}
    print(f'Base do CNPJ: {mes} ({len(arquivos)} arquivos)')
    dados = os.path.join(AQUI, 'dados')
    zips = os.path.join(dados, 'zips', mes)
    os.makedirs(zips, exist_ok=True)

    # 1) Estabelecimentos do município. Cada arquivo filtrado vira um cache em dados/filtrado/<mes>/, para
    #    que um reinício não precise baixar de novo o que já foi processado.
    cache = os.path.join(dados, 'filtrado', mes)
    os.makedirs(cache, exist_ok=True)
    achados = []
    for nome in sorted(k for k in arquivos if k.startswith('Estabelecimentos')):
        arq_cache = os.path.join(cache, f'{nome}.{a.municipio_tom}.csv')
        if os.path.exists(arq_cache):
            with open(arq_cache, encoding='utf-8', newline='') as f:
                doc = list(csv.DictReader(f))
            achados += doc
            print(f'  {nome}: {len(doc)} estabelecimentos (cache)', flush=True)
            continue
        destino = os.path.join(zips, nome)
        print(f'  baixando {nome} ({arquivos[nome] / 1e6:.0f} MB)', flush=True)
        baixa(s, f'{mes}/{nome}', arquivos[nome], destino, a.conexoes)
        doc = [dict(zip(EST, l)) for l in linhas_zip(destino)
               if len(l) >= 28 and l[20] == a.municipio_tom and l[19] == a.uf
               and (a.incluir_inativos or l[5] == '02')]
        with open(arq_cache + '.tmp', 'w', encoding='utf-8', newline='') as f:
            w = csv.DictWriter(f, EST)
            w.writeheader()
            w.writerows(doc)
        os.replace(arq_cache + '.tmp', arq_cache)
        achados += doc
        print(f'  {nome}: {len(doc)} estabelecimentos do município', flush=True)
        if not a.manter_zips:
            os.remove(destino)

    # 2) Empresas: razão social e natureza jurídica
    basicos = {e['cnpj_basico'] for e in achados}
    empresas = {}
    for nome in sorted(k for k in arquivos if k.startswith('Empresas')):
        destino = os.path.join(zips, nome)
        print(f'  baixando {nome} ({arquivos[nome] / 1e6:.0f} MB)', flush=True)
        baixa(s, f'{mes}/{nome}', arquivos[nome], destino, a.conexoes)
        for l in linhas_zip(destino):
            if l and l[0] in basicos:
                empresas[l[0]] = dict(zip(EMP, l))
        if not a.manter_zips:
            os.remove(destino)

    # 3) Naturezas jurídicas (tabela pequena) para o rótulo legível
    destino = os.path.join(zips, 'Naturezas.zip')
    baixa(s, f'{mes}/Naturezas.zip', arquivos['Naturezas.zip'], destino, 1)
    naturezas = {l[0]: l[1] for l in linhas_zip(destino) if len(l) >= 2}

    saida = os.path.join(dados, f'cnpj_{a.nome}.csv')
    campos = ['cnpj', 'razao_social', 'nome_fantasia', 'natureza_juridica', 'natureza_descricao', 'setor',
              'cnae_principal', 'matriz_filial', 'inicio_atividade', 'logradouro', 'numero', 'complemento',
              'bairro', 'cep', 'email', 'porte']
    with open(saida, 'w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, campos)
        w.writeheader()
        for e in achados:
            emp = empresas.get(e['cnpj_basico'], {})
            nat = emp.get('natureza_juridica', '')
            w.writerow({
                'cnpj': e['cnpj_basico'] + e['cnpj_ordem'] + e['cnpj_dv'],
                'razao_social': emp.get('razao_social', ''),
                'nome_fantasia': e['nome_fantasia'],
                'natureza_juridica': nat,
                'natureza_descricao': naturezas.get(nat, ''),
                # Tabela de natureza jurídica da Receita: 1xxx = administração pública; 2xxx = empresas
                # (2011 empresa pública e 2038 sociedade de economia mista são estatais); 3xxx = sem fins lucrativos.
                'setor': ('publico' if nat.startswith('1') or nat in ('2011', '2038')
                          else 'privado' if nat.startswith('2') else 'terceiro_setor' if nat.startswith('3')
                          else 'outro'),
                'cnae_principal': e['cnae_principal'],
                'matriz_filial': 'matriz' if e['matriz_filial'] == '1' else 'filial',
                'inicio_atividade': e['inicio_atividade'],
                'logradouro': ' '.join(x for x in (e['tipo_logradouro'], e['logradouro']) if x).strip(),
                'numero': e['numero'],
                'complemento': e['complemento'],
                'bairro': e['bairro'],
                'cep': e['cep'],
                'email': e['email'].strip().lower(),
                'porte': emp.get('porte', ''),
            })
    print(f'\n{len(achados)} estabelecimentos gravados em {saida}')


if __name__ == '__main__':
    sys.exit(main())

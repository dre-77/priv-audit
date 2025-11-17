#!/usr/bin/env python3
"""
auditoria_privacidade_injetada.py
Protótipo baseado em Playwright: injeta um script de monitoramento JS nas páginas
para coletar eventos de tempo de execução, buscar scripts internos e externos,
executar análises simples baseadas em regras e gravar os resultados em JSON.

Como usar (no PowerShell ou terminal):
  *não esqueça de usar 'cd' até o diretório deste arquivo*
  
  python -m pip install -r requirements.txt

  python -m playwright install

  python auditoria_privacidade_injetada.py --urls <URL dos sites escolhidos>

*Use '--no-headless' para visualizar o navegador.*

python tornar_legivel.py

*abra o arquivo last_results_readable.txt*


"""

#bibliotecas necessárias
import argparse, time, json, re
from urllib.parse import urlparse
import tldextract
from playwright.sync_api import sync_playwright

# Configurações principais
TEMPO_MAXIMO_NAV = 20000        # milissegundos
ESPERA_APOS_CARREGAR = 2.5      # segundos
MAX_TAMANHO_SCRIPT = 800000
MODO_HEADLESS = True

# Detectores de padrões de string (usando expressões regulares)
REGRAS = [
    # 1. Armazenamento e Cookies
    {"id":"cookie_write",
     "re": re.compile(r"document\.cookie\s*=", re.I),
     "severity": 8,
     "desc":"Escreve em document.cookie"},

    {"id":"cookie_read",
     "re": re.compile(r"document\.cookie(?!\s*=)", re.I),
     "severity": 3,
     "desc":"Lê document.cookie"},

    {"id":"storage_set",
     "re": re.compile(r"(?:localStorage|sessionStorage)\.setItem\s*\(", re.I),
     "severity": 5,
     "desc":"Usa localStorage/sessionStorage.setItem"},

    {"id":"storage_get",
     "re": re.compile(r"(?:localStorage|sessionStorage)\.getItem\s*\(", re.I),
     "severity": 2,
     "desc":"Usa localStorage/sessionStorage.getItem"},

    # 2. Execução de Código e Injeção
    {"id":"eval_usage",
     "re": re.compile(r"\beval\s*\(|new\s+Function\s*\(", re.I),
     "severity": 9,
     "desc":"Usa eval() ou new Function() (alto risco/obfuscação)"},

    {"id":"dynamic_injection",
     "re": re.compile(r"(?:innerHTML\s*=|insertAdjacentHTML|createElement\(['\"]script['\"]\))", re.I),
     "severity": 7,
     "desc":"Possível injeção dinâmica de script"},

    # 3. Rede e Exfiltração de Dados
    {"id":"fetch_xhr",
     "re": re.compile(r"\bfetch\s*\(|\bnew\s+XMLHttpRequest\s*\(", re.I),
     "severity": 6,
     "desc":"Usa fetch() ou XHR para comunicação de rede"},

    {"id":"beacon_exit_tracking",
     "re": re.compile(r"navigator\.sendBeacon\s*\(|fetch\s*\([^)]*{[^}]*\bkeepalive\s*:\s*true", re.I),
     "severity": 8,
     "desc":"Usa sendBeacon ou fetch(..., {keepalive:true}) (tracking de saída)"},

    {"id":"webrtc_ip_leak",
     "re": re.compile(r"new\s+RTCPeerConnection\s*\(", re.I),
     "severity": 8,
     "desc":"Uso de WebRTC (pode vazar IP real)"},

    # 4. Fingerprinting
    {"id":"graphics_fingerprinting",
     "re": re.compile(r"\.getContext\s*\(\s*['\"](?:2d|webgl|experimental-webgl)['\"]\s*\)|toDataURL\s*\(|\.getParameter\s*\(", re.I),
     "severity": 7,
     "desc":"Operações Canvas/WebGL (fingerprinting)"},

    {"id":"audio_fingerprinting",
     "re": re.compile(r"new\s+(?:AudioContext|OfflineAudioContext)\s*\(", re.I),
     "severity": 7,
     "desc":"Uso da AudioContext API (fingerprinting de áudio)"},

    {"id":"navigator_fingerprinting",
     "re": re.compile(r"navigator\.(?:userAgent|language|platform|plugins|hardwareConcurrency|deviceMemory|doNotTrack)", re.I),
     "severity": 4,
     "desc":"Acesso a propriedades do navigator (fingerprinting)"},

    {"id":"screen_fingerprinting",
     "re": re.compile(r"screen\.(?:width|height|colorDepth|pixelDepth)", re.I),
     "severity": 3,
     "desc":"Acesso a propriedades da tela"},

    {"id":"timezone_fingerprinting",
     "re": re.compile(r"\.getTimezoneOffset\s*\(", re.I),
     "severity": 4,
     "desc":"Leitura do fuso horário (getTimezoneOffset)"},

    # 5. APIs de Sensores e Mídia
    {"id":"geolocation",
     "re": re.compile(r"geolocation\.get(CurrentPosition|Position)\s*\(", re.I),
     "severity": 8,
     "desc":"Uso da API de geolocalização"},

    {"id":"usermedia",
     "re": re.compile(r"(?:navigator\.mediaDevices\.getUserMedia|getUserMedia)\s*\(", re.I),
     "severity": 8,
     "desc":"Solicitação de acesso à câmera/microfone"},

    # 6. Rastreamento de Eventos e Interação
    {"id":"exit_tracking_events",
     "re": re.compile(r"\.addEventListener\s*\(\s*['\"](?:pagehide|visibilitychange|beforeunload|unload)['\"]", re.I),
     "severity": 6,
     "desc":"Rastreamento de eventos de saída/visibilidade"},

    {"id":"session_replay_events",
     "re": re.compile(r"\.addEventListener\s*\(\s*['\"](?:mousemove|keydown|scroll|click)['\"]", re.I),
     "severity": 3,
     "desc":"Possível session-replay (mouse/teclado/scroll)"}
]


def obter_dominio(url):
    try:
        ext = tldextract.extract(url)
        if ext.registered_domain:
            return ext.registered_domain
        p = urlparse(url)
        return p.netloc
    except Exception:
        try:
            return urlparse(url).netloc
        except Exception:
            return url

def analisar_texto_script(texto):
    achados = []
    trecho = (texto or "")[:20000]
    for r in REGRAS:
        try:
            if r["re"].search(trecho):
                achados.append({"rule": r["id"], "desc": r["desc"], "severity": r["severity"]})
        except re.error:
            pass
    return achados

def calcular_percentual_exposicao(agg):
    total = agg.get("total_severity", 0)
    terceiros = agg.get("third_party_count", 0)
    scripts = max(1, agg.get("num_scripts", 1))
    eventos = agg.get("events_score", 0)
    base = (total / scripts) * 2.0
    fator_terceiros = 1.0 + min(2.0, terceiros * 0.12)
    bruto = base * fator_terceiros + eventos
    exposicao = int(max(0, min(100, bruto)))
    return exposicao

def opiniao_para(exposicao, categoria):
    expectativas = {
        "youtube": (40, 75),
        "social": (50, 90),
        "adult": (60, 95),
        "default": (30, 70)
    }
    baixo, alto = expectativas.get(categoria, expectativas["default"])
    if exposicao < baixo:
        return f"Abaixo do esperado para {categoria}. Mais amigável à privacidade que a média."
    elif exposicao <= alto:
        return f"Dentro da faixa normal para {categoria}. Exposição e rastreamento moderados a altos esperados."
    else:
        return f"Acima do esperado para {categoria}. Rastreio e solicitações incomumente extensos."

CAMINHO_INJECAO_JS = "monitor_injetado.js"

def analisar_pagina(playwright, url, categoria_hint="default", headless=MODO_HEADLESS):
    navegador = playwright.chromium.launch(headless=headless)
    contexto = navegador.new_context()
    pagina = contexto.new_page()

    eventos_execucao = []

    def ao_relatar_evento(source, payload):
        eventos_execucao.append(payload)

    pagina.expose_binding("privAuditReport", ao_relatar_evento)

    with open(CAMINHO_INJECAO_JS, "r", encoding="utf-8") as f:
        codigo_inicial = f.read()
    pagina.add_init_script(codigo_inicial)

    requisicoes = []
    urls_reqs = set()

    def ao_requisitar(req):
        urls_reqs.add(req.url)
        requisicoes.append({"url": req.url, "method": req.method, "resource_type": req.resource_type})

    pagina.on("request", ao_requisitar)

    try:
        pagina.goto(url, timeout=TEMPO_MAXIMO_NAV, wait_until="networkidle")
    except Exception as e:
        print(f"[!] Problema ao navegar para {url}: {e}")

    time.sleep(ESPERA_APOS_CARREGAR)

    try:
        infos_scripts = pagina.evaluate("""() => {
            const arr = [];
            for (const s of Array.from(document.scripts || [])) {
                arr.push({ src: s.src || null, text: s.src ? null : s.textContent || '' });
            }
            return arr;
        }""")
    except Exception as e:
        print("[!] Falha ao coletar scripts:", e)
        infos_scripts = []

    externos, embutidos, vistos = [], [], set()
    for info in infos_scripts:
        src = info.get("src")
        if src:
            if src not in vistos:
                externos.append(src)
                vistos.add(src)
        else:
            embutidos.append(info.get("text") or "")

    corpos_scripts = []
    for src in externos:
        corpo = ""
        try:
            resp = contexto.request.get(src, timeout=8000)
            if resp and resp.ok:
                corpo = resp.text()[:MAX_TAMANHO_SCRIPT]
        except Exception:
            try:
                corpo = pagina.evaluate(f"fetch({json.dumps(src)}).then(r=>r.text()).catch(()=>null)") or ""
            except Exception:
                corpo = ""
        corpos_scripts.append({"url": src, "content": corpo})

    for i, txt in enumerate(embutidos):
        corpos_scripts.append({"url": f"inline#{i+1}", "content": txt})

    severidade_total = 0
    relatorios_scripts = []
    dominios_terceiros = set()
    dominio_pagina = obter_dominio(url)

    for s in corpos_scripts:
        conteudo = s.get("content", "") or ""
        achados = analisar_texto_script(conteudo)
        sev = sum(f["severity"] for f in achados)
        severidade_total += sev
        for m in re.findall(r"https?://[A-Za-z0-9_\-\.:/%]+", conteudo):
            dominios_terceiros.add(obter_dominio(m))
        relatorios_scripts.append({"url": s.get("url"), "length": len(conteudo), "findings": achados, "severity_sum": sev})

    dominios_reqs = [obter_dominio(u) for u in urls_reqs]
    terceiros_final = set(d for d in dominios_reqs if d and d != dominio_pagina)

    pontuacao_eventos = 0
    for ev in eventos_execucao:
        try:
            t = (ev.get("detail", {}) or ev.get("type") or "").lower()
        except Exception:
            t = ""
        if "cookie" in t: pontuacao_eventos += 3
        if "geolocation" in t: pontuacao_eventos += 8
        if "fingerprint" in t: pontuacao_eventos += 6
        if "media" in t: pontuacao_eventos += 8
        if "network" in t: pontuacao_eventos += 2

    for s in corpos_scripts:
        c = s.get("content", "") or ""
        if re.search(r"geolocation\.get(CurrentPosition|Position)", c): pontuacao_eventos += 8
        if re.search(r"getUserMedia\s*\(", c): pontuacao_eventos += 8
        if re.search(r"toDataURL\s*\(|getContext\s*\(", c): pontuacao_eventos += 6

    agg = {
        "total_severity": severidade_total,
        "num_scripts": len(corpos_scripts),
        "third_party_count": len(terceiros_final),
        "events_score": pontuacao_eventos
    }
    exposicao = calcular_percentual_exposicao(agg)

    resumo = {
        "page": url,
        "page_domain": dominio_pagina,
        "category_hint": categoria_hint,
        "num_scripts": len(corpos_scripts),
        "third_party_domains": list(terceiros_final)[:60],
        "observed_requests_count": len(requisicoes),
        "script_reports": relatorios_scripts,
        "runtime_events": eventos_execucao,
        "agg": agg,
        "exposure_percent": exposicao,
        "opinion": opiniao_para(exposicao, categoria_hint)
    }

    contexto.close()
    navegador.close()
    return resumo

def main(urls, headless=True):
    resultados = {}
    with sync_playwright() as p:
        for url in urls:
            print(f"\n== Analisando site: {url}")
            try:
                res = analisar_pagina(p, url, categoria_hint="default", headless=headless)
            except Exception as e:
                res = {"error": str(e)}
            resultados[url] = res
            if "error" in res:
                print(" Erro:", res["error"])
            else:
                print(f" Exposição: {res['exposure_percent']}% ; domínios de terceiros: {len(res['third_party_domains'])} ; scripts: {res['num_scripts']}")
    with open("ultimos_resultados.json", "w", encoding="utf-8") as f:
        json.dump(resultados, f, indent=2, ensure_ascii=False)
    print("Resultados salvos em ultimos_resultados.json")

if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--urls', nargs='+', help='URLs para analisar', required=True)
    ap.add_argument('--no-headless', dest='headless', action='store_false', help='Mostrar navegador para depuração (mais lento)')
    args = ap.parse_args()
    main(args.urls, headless=args.headless)
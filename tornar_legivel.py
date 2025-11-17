#!/usr/bin/env python3
"""
tornar_legivel.py
Pós-processa o arquivo ultimos_resultados.json em texto e CSV legíveis para humanos (usando pandas).

Execute após auditoria_privacidade_injetada.py:
  python auditoria_privacidade_injetada.py --urls <urls...>
  python tornar_legivel.py
Gera os seguintes arquivos de saída:
  - ultimos_resultados_legivel.json
  - ultimos_resultados_legivel.txt
  - resumo_ultimos_resultados.csv
"""
import json
import os
from collections import Counter, defaultdict

# importar pandas com um fallback se não estiver instalado
try:
    import pandas as pd
    TEM_PANDAS = True
except ImportError:
    TEM_PANDAS = False

ENTRADA = "ultimos_resultados.json"
SAIDA_JSON = "ultimos_resultados_legivel.json"
SAIDA_TXT = "ultimos_resultados_legivel.txt"


def principais_achados(relatorios_scripts, top_n=5):
    cont = Counter()
    severidade = defaultdict(int)
    for s in relatorios_scripts:
        for f in s.get("findings", []):
            r = f.get("rule")
            cont[r] += 1
            severidade[r] += f.get("severity", 0)
    comuns = cont.most_common(top_n)
    return [{"rule": r, "count": c, "severity_sum": severidade[r]} for r, c in comuns]


def contagem_eventos_tempo_execucao(eventos_tempo_execucao):
    c = Counter()
    for ev in eventos_tempo_execucao or []:
        tipo = ""
        if isinstance(ev, dict):
            tipo = (ev.get("type") or (ev.get("detail") or {}).get("type") or ev.get("detail") or "")
        c[str(tipo).lower()] += 1
    return dict(c)


def recomendacoes_simples(estrutura):
    recs = []
    exposicao = estrutura.get("exposure_percent", 0)
    if exposicao >= 80:
        recs.append("Alta exposição: considere bloquear rastreadores de terceiros e usar extensões de privacidade rigorosas.")
    elif exposicao >= 50:
        recs.append("Exposição moderada: revise domínios de terceiros e considere bloqueio seletivo de rastreadores.")
    else:
        recs.append("Baixa exposição: o site parece relativamente amigável à privacidade em comparação com a média.")

    regras = {f["rule"] for f in estrutura.get("top_findings", [])}
    if any("cookie" in r for r in regras) or "storage.cookie.write" in estrutura.get("runtime_events_summary", {}):
        recs.append("Cookies detectados: verifique as configurações de cookies e considere bloquear cookies de terceiros.")
    if any("getusermedia" in r or "media" in r for r in regras) or estrutura.get("runtime_events_summary", {}).get("sensitive.media.request", 0) > 0:
        recs.append("Uso da API de mídia: a página pode solicitar acesso à câmera/microfone — evite conceder a menos que necessário.")
    if any("geolocation" in r for r in regras) or estrutura.get("runtime_events_summary", {}).get("sensitive.geolocation.request", 0) > 0:
        recs.append("Geolocalização: a página solicita localização — permita apenas se for esperado/necessário.")
    if not recs:
        recs.append("Nenhuma ação imediata sugerida.")
    return recs


def interpretar_um(pagina, dados):
    if not isinstance(dados, dict):
        return {"summary_text": f"Sem dados estruturados para {pagina}", "structured_summary": {}}
    if "error" in dados:
        t = f"Falha na auditoria para {pagina}: {dados.get('error')}"
        return {"summary_text": t, "structured_summary": {"error": dados.get("error")}}

    relatorios_scripts = dados.get("script_reports", [])
    principais = principais_achados(relatorios_scripts, top_n=6)
    cont_eventos = contagem_eventos_tempo_execucao(dados.get("runtime_events", []))
    terceiros = dados.get("third_party_domains", []) or []

    exposicao = dados.get("exposure_percent", 0)
    opiniao = dados.get("opinion") or ""
    lista_riscos = ", ".join([f"{x['rule']} ({x['count']})" for x in principais]) or "nenhum detectado"
    top_terceiros = ", ".join(terceiros[:6]) or "nenhum"

    paragrafo = (
        f"Auditoria para {pagina}:\n"
        f"- Exposição: {exposicao}% — {opiniao}\n"
        f"- Scripts analisados: {dados.get('num_scripts', 'N/A')}; Requisições observadas: {dados.get('observed_requests_count', 'N/A')}\n"
        f"- Principais alertas técnicos: {lista_riscos}.\n"
        f"- Principais domínios de terceiros observados: {top_terceiros}.\n"
        f"- Eventos de tempo de execução: {sum(cont_eventos.values())} evento(s) ({', '.join([f'{k}:{v}' for k,v in cont_eventos.items()])}).\n"
    )
    recs = recomendacoes_simples({
        "exposure_percent": exposicao,
        "top_findings": principais,
        "runtime_events_summary": cont_eventos
    })

    paragrafo += "- Recomendações: " + " ".join(recs)

    estruturado = {
        "page": pagina,
        "exposure_percent": exposicao,
        "opinion": opiniao,
        "num_scripts": dados.get("num_scripts"),
        "observed_requests_count": dados.get("observed_requests_count"),
        "top_findings": principais,
        "third_party_domains": terceiros,
        "runtime_event_counts": cont_eventos,
        "recommendations": recs
    }
    return {"summary_text": paragrafo, "structured_summary": estruturado}


def main():
    if not os.path.exists(ENTRADA):
        print(f"Arquivo de entrada {ENTRADA} não encontrado. Execute auditoria_privacidade_injetada.py primeiro.")
        return

    with open(ENTRADA, "r", encoding="utf-8") as f:
        resultados = json.load(f)

    legivel = {}
    linhas = []
    for pagina, dados in resultados.items():
        interpretado = interpretar_um(pagina, dados)
        legivel[pagina] = interpretado
        s = interpretado["structured_summary"]
        if "error" in s:
            linhas.append({
                "page": pagina,
                "exposure_percent": None,
                "num_scripts": None,
                "third_party_count": None,
                "observed_requests_count": None,
                "top_findings": "ERRO",
                "top_third_party": None,
            })
        else:
            linhas.append({
                "page": pagina,
                "exposure_percent": s.get("exposure_percent"),
                "num_scripts": s.get("num_scripts"),
                "third_party_count": len(s.get("third_party_domains") or []),
                "observed_requests_count": s.get("observed_requests_count"),
                "top_findings": ";".join([f"{x['rule']}({x['count']})" for x in s.get("top_findings", [])]),
                "top_third_party": ",".join(s.get("third_party_domains", [])[:6])
            })

    with open(SAIDA_JSON, "w", encoding="utf-8") as f:
        json.dump(legivel, f, indent=2, ensure_ascii=False)
    with open(SAIDA_TXT, "w", encoding="utf-8") as f:
        for pagina, v in legivel.items():
            f.write(v["summary_text"] + "\n\n")

    if TEM_PANDAS:
        df = pd.DataFrame(linhas)
        print(f"Arquivos gravados: {SAIDA_JSON} e {SAIDA_TXT}.")

if __name__ == "__main__":
    main()
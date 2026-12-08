#!/usr/bin/env python3
"""
Painel de política de tráfego - NE8000 (alias 'bng') via bastion VIPNET.

Uso:  python coletor.py      (Windows: py coletor.py)
Abre:  http://127.0.0.1:8765

- Consulta o equipamento a cada 60 s pelo bastion (chave SSH, sem senha).
- Usa apenas a biblioteca padrão do Python.
- Só serve em 127.0.0.1. Não guarda credenciais.
"""
import json
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

# ---------------- configuração ----------------
BASTION_HOST = "200.39.135.9"
BASTION_PORT = "2213"
BASTION_USER = "marcelo"
ALIAS = "bng"
COMANDO = "display traffic policy statistics ucl inbound verbose classifier-based | no-more"
INTERVALO = 60          # segundos
TIMEOUT_SSH = 120       # segundos
PORTA_WEB = 8765
HISTORICO = 180         # amostras guardadas por classificador (3 h a 1/min)
TZ = timezone(timedelta(hours=-3))  # GMT-3

DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------- parser ----------------
ROTULOS = {"Matched", "Passed", "Dropped", "Green", "Yellow", "Red"}


def _nums(s):
    return [int(x.replace(",", "")) for x in re.findall(r"\d[\d,]*", s)]


def parse(texto):
    """Converte a saída do 'display traffic policy statistics' em dicionário."""
    out = {"policy": None, "slot": None, "applied": None, "status": None,
           "classifiers": []}
    cur = None
    secao = None   # 'tot' (Packets/Bytes) ou 'rate' (pps/bps)
    car = False    # bloco "Current CAR statistics"

    for raw in texto.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("Traffic policy inbound:"):
            out["policy"] = s.split(":", 1)[1].strip()
        elif s.startswith("Slot:"):
            out["slot"] = s.split(":", 1)[1].strip()
        elif s.startswith("Traffic policy applied at"):
            out["applied"] = s[len("Traffic policy applied at"):].strip()
        elif s.startswith("Current status:"):
            out["status"] = s.split(":", 1)[1].strip()
        elif s.startswith("Classifier:"):
            cur = {"name": s.split(":", 1)[1].strip(), "behavior": None,
                   "tot": {}, "rate": {}, "car_tot": {}, "car_rate": {}}
            out["classifiers"].append(cur)
            secao, car = None, False
        elif cur is None:
            continue
        elif s.startswith("Behavior:"):
            cur["behavior"] = s.split(":", 1)[1].strip()
        elif s.startswith("Current CAR statistics"):
            car = True
            secao = None
        elif s.startswith("Item"):
            secao = "rate" if "pps" in s else "tot"
        else:
            m = re.match(r"^(\+--)?([A-Za-z]+)", s)
            if not m or m.group(2) not in ROTULOS or secao is None:
                continue
            valores = _nums(s[m.end():])
            if len(valores) < 2:
                continue
            if car:
                destino = cur["car_rate"] if secao == "rate" else cur["car_tot"]
            else:
                destino = cur["rate"] if secao == "rate" else cur["tot"]
            destino[m.group(2)] = valores[:2]
    return out


def resumo(parsed):
    """Monta a estrutura usada pelo painel."""
    itens = []
    for c in parsed["classifiers"]:
        tot, rate = c["tot"], c["rate"]
        m_pk = tot.get("Matched", [0, 0])[0]
        d_pk = tot.get("Dropped", [0, 0])[0]
        dr_pps = rate.get("Dropped", [0, 0])[0]
        m_pps = rate.get("Matched", [0, 0])[0]
        car = None
        if c["car_tot"]:
            car = {
                "total": c["car_tot"],
                "rate": c["car_rate"],
                "estado": "vermelho" if c["car_rate"].get("Red", [0])[0] > 0 else "verde",
            }
        itens.append({
            "name": c["name"],
            "behavior": c["behavior"],
            "matched_pkts": m_pk,
            "matched_bytes": tot.get("Matched", [0, 0])[1],
            "dropped_pkts": d_pk,
            "pps": m_pps,
            "bps": rate.get("Matched", [0, 0])[1],
            "dropped_pps": dr_pps,
            "dropped_bps": rate.get("Dropped", [0, 0])[1],
            "drop_pct_total": round(100.0 * d_pk / m_pk, 2) if m_pk else 0.0,
            "drop_pct_rate": round(100.0 * dr_pps / m_pps, 2) if m_pps else 0.0,
            "car": car,
        })
    return {"policy": parsed["policy"], "slot": parsed["slot"],
            "applied": parsed["applied"], "status": parsed["status"],
            "classifiers": itens}


# ---------------- estado e coleta ----------------
ESTADO = {
    "ok": False,
    "erro": None,
    "atualizado_em": None,
    "proxima_em": None,
    "dados": None,
    "historico": {},      # nome -> lista de amostras
    "anterior": {},       # nome -> (timestamp, matched_pkts)
}
LOCK = threading.Lock()


def coletar_saida():
    destino = f"{BASTION_USER}@{BASTION_HOST}"
    remoto = f"~/bin/vq {ALIAS} '{COMANDO}'"
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=20",
           "-p", BASTION_PORT, destino, remoto]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT_SSH)
    if r.returncode != 0 and not r.stdout.strip():
        raise RuntimeError((r.stderr or "ssh falhou").strip()[-400:])
    return r.stdout


def atualizar():
    agora = datetime.now(TZ)
    try:
        texto = coletar_saida()
        dados = resumo(parse(texto))
        if not dados["classifiers"]:
            raise RuntimeError("Nenhum classificador encontrado na saída.")
        ts = time.time()
        with LOCK:
            for c in dados["classifiers"]:
                nome = c["name"]
                taxa_calc = None
                if nome in ESTADO["anterior"]:
                    t0, p0 = ESTADO["anterior"][nome]
                    dt = ts - t0
                    if dt > 0 and c["matched_pkts"] >= p0:
                        taxa_calc = round((c["matched_pkts"] - p0) / dt, 1)
                ESTADO["anterior"][nome] = (ts, c["matched_pkts"])
                serie = ESTADO["historico"].setdefault(nome, [])
                serie.append({
                    "t": agora.strftime("%H:%M:%S"),
                    "pps": c["pps"], "bps": c["bps"],
                    "dropped_pps": c["dropped_pps"],
                    "pps_calc": taxa_calc,
                })
                del serie[:-HISTORICO]
            ESTADO.update(ok=True, erro=None, dados=dados,
                          atualizado_em=agora.isoformat(timespec="seconds"))
    except Exception as e:  # mantém a última leitura válida
        with LOCK:
            ESTADO.update(ok=False, erro=str(e) or repr(e),
                          atualizado_em=agora.isoformat(timespec="seconds"))


def laco_coleta():
    while True:
        atualizar()
        proxima = time.time() + INTERVALO
        with LOCK:
            ESTADO["proxima_em"] = datetime.fromtimestamp(proxima, TZ).isoformat(timespec="seconds")
        time.sleep(INTERVALO)


# ---------------- servidor web ----------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # silencia log por requisição
        pass

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(DIR, "index.html"), "rb") as f:
                corpo = f.read()
            self._enviar(200, "text/html; charset=utf-8", corpo)
        elif self.path == "/api/data":
            with LOCK:
                corpo = json.dumps({
                    "ok": ESTADO["ok"], "erro": ESTADO["erro"],
                    "atualizado_em": ESTADO["atualizado_em"],
                    "proxima_em": ESTADO["proxima_em"],
                    "intervalo": INTERVALO,
                    "dados": ESTADO["dados"],
                    "historico": ESTADO["historico"],
                }, ensure_ascii=False).encode("utf-8")
            self._enviar(200, "application/json; charset=utf-8", corpo)
        else:
            self._enviar(404, "text/plain; charset=utf-8", b"nao encontrado")

    def _enviar(self, codigo, tipo, corpo):
        self.send_response(codigo)
        self.send_header("Content-Type", tipo)
        self.send_header("Content-Length", str(len(corpo)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(corpo)


def main():
    threading.Thread(target=laco_coleta, daemon=True).start()
    servidor = ThreadingHTTPServer(("127.0.0.1", PORTA_WEB), Handler)
    print(f"Painel em http://127.0.0.1:{PORTA_WEB}  (Ctrl+C para parar)")
    try:
        servidor.serve_forever()
    except KeyboardInterrupt:
        print("Encerrado.")


if __name__ == "__main__":
    main()

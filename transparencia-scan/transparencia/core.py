#!/usr/bin/env python3
"""transparencia_scan - verifica, LOCALMENTE e em modo so de leitura, que software de
monitorizacao/gestao/seguranca existe neste computador. Nao envia dados, nao altera nada,
nao precisa de administrador. Windows, macOS e Linux."""
import argparse, datetime, getpass, hashlib, html, json, os, platform, re, shutil, subprocess, sys
from pathlib import Path

def _recurso(nome):
    if getattr(sys, "frozen", False):
        return Path(sys._MEIPASS) / "transparencia" / nome
    return Path(__file__).resolve().parent / nome
HOME = Path(os.environ.get("TRANSPARENCIA_HOME", Path.home() / ".transparencia"))
SO = platform.system()  # Windows / Darwin / Linux

def run(cmd, shell=False, t=25):
    try:
        extra = {"creationflags": 0x08000000} if SO == "Windows" else {}
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=t, shell=shell, **extra)
        return r.stdout or ""
    except Exception:
        return ""

def ps(cmd):
    exe = shutil.which("powershell") or shutil.which("pwsh")
    return run([exe, "-NoProfile", "-NonInteractive", "-Command", cmd]) if exe else ""

def pj(texto):
    try:
        v = json.loads(texto) if texto.strip() else []
        return v if isinstance(v, list) else [v]
    except Exception:
        return []

# ---------- recolha: cada facto = dict(tipo, nome, detalhe) ----------
def f(tipo, nome, detalhe=""):
    return {"tipo": tipo, "nome": str(nome or ""), "detalhe": str(detalhe or "")}

def col_windows():
    out = []
    for p in pj(ps("Get-Process | Select-Object Name,Path | ConvertTo-Json -Compress")):
        out.append(f("processo", p.get("Name"), p.get("Path")))
    for s in pj(ps("Get-CimInstance Win32_Service | Select-Object Name,DisplayName,PathName,State | ConvertTo-Json -Compress")):
        out.append(f("servico", s.get("Name"), f"{s.get('DisplayName')} | {s.get('PathName')} | {s.get('State')}"))
    for a in pj(ps("Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object DisplayName | Select-Object DisplayName,Publisher | ConvertTo-Json -Compress")):
        out.append(f("programa", a.get("DisplayName"), a.get("Publisher")))
    for t in pj(ps("Get-ScheduledTask | Select-Object TaskName,TaskPath | ConvertTo-Json -Compress")):
        out.append(f("tarefa", t.get("TaskName"), t.get("TaskPath")))
    for c in pj(ps("Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Select-Object RemoteAddress,RemotePort,OwningProcess | ConvertTo-Json -Compress")):
        pid = c.get("OwningProcess")
        nome = ps(f"(Get-Process -Id {int(pid)} -ErrorAction SilentlyContinue).Name").strip() if str(pid).isdigit() else ""
        out.append(f("ligacao", f"{c.get('RemoteAddress')}:{c.get('RemotePort')}", nome))
    for d in pj(ps("Get-DnsClientCache | Select-Object -ExpandProperty Entry | ConvertTo-Json -Compress")):
        out.append(f("dns", d))
    for c in pj(ps("Get-ChildItem Cert:\\LocalMachine\\Root | Select-Object Subject,Thumbprint | ConvertTo-Json -Compress")):
        out.append(f("certificado_raiz", c.get("Subject"), c.get("Thumbprint")))
    out.append(f("gestao", "dsregcmd", run("dsregcmd /status", shell=True)[:3000]))
    out += col_sensores_windows()
    for ext in pj(ps("Get-ChildItem \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\*\\Extensions\\*\" -Directory -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName | ConvertTo-Json -Compress")):
        out.append(f("extensao_browser", Path(str(ext)).name, ext))
    return out

PS_SENSORES = (
    "$b='HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore';"
    "$o=@();foreach($c in 'webcam','microphone'){foreach($r in \"$b\\$c\",\"$b\\$c\\NonPackaged\"){"
    "Get-ChildItem $r -ErrorAction SilentlyContinue|ForEach-Object{$p=Get-ItemProperty $_.PSPath;"
    "if($p.LastUsedTimeStart -gt 0 -and $p.LastUsedTimeStop -eq 0){$o+=[pscustomobject]@{D=$c;A=$_.PSChildName}}}}};"
    "$o|ConvertTo-Json -Compress")

def col_sensores_windows():
    """Webcam/microfone EM USO neste momento (so leitura do registo). Experimental."""
    out = []
    for s in pj(ps(PS_SENSORES)):
        disp = "camara" if s.get("D") == "webcam" else "microfone"
        app = str(s.get("A") or "").replace("#", "\\")
        out.append(f("camara_microfone", Path(app).name or app, f"{disp} em uso agora ({app})"))
    return out

def col_posix_comum():
    out = []
    for l in run(["ps", "-axo", "pid,comm,args"]).splitlines()[1:]:
        p = l.split(None, 2)
        if len(p) >= 2:
            out.append(f("processo", Path(p[1]).name, p[2] if len(p) > 2 else ""))
    for l in run("ss -tupn 2>/dev/null || netstat -an", shell=True).splitlines()[1:]:
        if "ESTAB" in l:
            out.append(f("ligacao", l.split()[-2] if len(l.split()) > 2 else l, l))
    return out

def col_macos():
    out = col_posix_comum()
    perfis = run(["profiles", "list"])
    out.append(f("gestao", "profiles list", perfis[:3000]))
    for pasta in ["/Applications", str(Path.home() / "Applications")]:
        if os.path.isdir(pasta):
            for n in os.listdir(pasta):
                out.append(f("programa", n, pasta))
    for pasta in ["/Library/LaunchDaemons", "/Library/LaunchAgents", str(Path.home() / "Library/LaunchAgents")]:
        if os.path.isdir(pasta):
            for n in os.listdir(pasta):
                out.append(f("servico", n, pasta))
    for l in run(["launchctl", "list"]).splitlines()[1:]:
        p = l.split("\t")
        if len(p) == 3:
            out.append(f("servico", p[2], "launchctl"))
    out.append(f("nota", "permissoes",
        "Verifica manualmente: Definicoes do Sistema > Privacidade e Seguranca > Gravacao de Ecra / Acessibilidade / Monitorizacao de Entrada."))
    return out

def col_linux():
    out = col_posix_comum()
    for l in run("systemctl list-units --type=service --all --no-legend --plain 2>/dev/null", shell=True).splitlines():
        p = l.split(None, 4)
        if p:
            out.append(f("servico", p[0], " ".join(p[1:4])))
    for cmd in ["dpkg-query -W -f='${Package} ${Version}\\n' 2>/dev/null", "rpm -qa 2>/dev/null", "snap list 2>/dev/null", "flatpak list 2>/dev/null"]:
        for l in run(cmd, shell=True).splitlines():
            if l.strip():
                out.append(f("programa", l.split()[0], l))
    for pasta in ["/etc/cron.d", str(Path.home() / ".config/autostart"), "/etc/xdg/autostart"]:
        if os.path.isdir(pasta):
            for n in os.listdir(pasta):
                out.append(f("arranque", n, pasta))
    return out

def recolher():
    return {"Windows": col_windows, "Darwin": col_macos, "Linux": col_linux}.get(SO, col_posix_comum)()

# ---------- assinaturas e pontuacao ----------
def _lista_completa(caminho=None):
    base = json.loads(Path(caminho or _recurso("assinaturas.json")).read_text(encoding="utf-8"))
    if caminho:
        return base
    try:
        from . import updater
        novo = updater.lista_em_cache(HOME, int(base.get("serial", 0)))
        return novo or base
    except Exception:
        return base

def carregar_sig(caminho=None):
    return _lista_completa(caminho)["categorias"]

def serial_atual():
    return int(_lista_completa().get("serial", 0))

def atualizar_assinaturas():
    from . import updater
    return updater.atualizar(serial_atual(), HOME)

def chave(x):
    return f"{x['tipo']}::{x['nome'].lower()}"

def classificar(fact, sig):
    texto = f"{fact['nome']} {fact['detalhe']}".lower()
    alvo = texto if fact["tipo"] != "certificado_raiz" else ""
    for cat, d in sig.items():
        if fact["tipo"] in ("dns", "ligacao"):
            if any(dom in texto for dom in d["dominios"]) and d["dominios"]:
                return cat, f"dominio de {cat} em {fact['tipo']}"
        if alvo:
            for n in d["nomes"]:
                if len(n) <= 5:
                    if re.search(rf"(?<![a-z0-9]){re.escape(n)}(?![a-z0-9])", alvo):
                        return cat, f"nome '{n}'"
                elif n in alvo:
                    return cat, f"nome '{n}'"
    return None, ""

CAMINHOS_SUSPEITOS = re.compile(r"(\\temp\\|/tmp/|\\appdata\\local\\temp|/var/tmp/)", re.I)

def avaliar(factos, sig, baseline):
    base = set(baseline) if baseline else None
    achados = []
    for x in factos:
        cat, porque = classificar(x, sig)
        pts, razoes = 0, []
        if x["tipo"] == "camara_microfone":
            cat, porque = "sensor", "acesso em uso"
            pts += 4; razoes.append("+4 " + x["detalhe"].split(" (")[0])
        if cat and x["tipo"] != "camara_microfone":
            pts += sig[cat]["pontos"]; razoes.append(f"+{sig[cat]['pontos']} {porque}")
        novo = base is not None and chave(x) not in base and x["tipo"] not in ("ligacao", "nota", "gestao", "dns")
        if novo and x["tipo"] in ("servico", "tarefa", "arranque", "programa", "certificado_raiz", "extensao_browser"):
            pts += 3; razoes.append("+3 novo desde a referencia")
        elif novo and x["tipo"] == "processo":
            pts += 1; razoes.append("+1 processo novo")
        if x["tipo"] in ("processo", "servico") and CAMINHOS_SUSPEITOS.search(x["detalhe"]):
            pts += 3; razoes.append("+3 corre a partir de pasta temporaria")
        if x["tipo"] == "certificado_raiz" and novo:
            pts += 2; razoes.append("+2 certificado raiz novo (pode permitir inspecao de trafego cifrado)")
        if pts or x["tipo"] == "gestao":
            achados.append({**x, "categoria": cat or "outro", "pontos": pts, "razoes": razoes})
    # agrupa por (categoria, nome)
    ag = {}
    for a in achados:
        k = (a["categoria"], a["nome"].lower(), a["tipo"])
        if k not in ag or a["pontos"] > ag[k]["pontos"]:
            ag[k] = a
    return sorted(ag.values(), key=lambda a: -a["pontos"])

def nivel(p):
    return "ALERTA" if p >= 8 else "REVER" if p >= 4 else "INFO"

# ---------- relatorio ----------
CARTA = """Assunto: Pedido de informacao sobre monitorizacao no equipamento de trabalho

Exmos. Senhores,

Ao abrigo do dever de informacao previsto no artigo 20.o do Codigo do Trabalho e dos artigos 13.o e 15.o do RGPD, venho solicitar, por escrito, o seguinte:

1. Que software de monitorizacao, seguranca ou gestao esta instalado no meu equipamento de trabalho, nomeadamente: {lista}.
2. Que dados sao recolhidos por cada um (por exemplo: ecra, teclado, localizacao, sites, aplicacoes, ficheiros).
3. A finalidade de cada recolha e o seu fundamento juridico.
4. Durante quanto tempo os dados sao conservados e quem tem acesso a eles.
5. Se algum destes dados e utilizado para avaliar o meu desempenho profissional.
6. Copia da politica interna de utilizacao e monitorizacao dos equipamentos.

Agradeco resposta no prazo legal (um mes).

Com os melhores cumprimentos,
{nome}
{data}
"""

def gerar_relatorio(achados, sig, modo, destino):
    contagem = {"ALERTA": 0, "REVER": 0, "INFO": 0}
    for a in achados:
        contagem[nivel(a["pontos"])] += 1
    linhas = ""
    for a in achados:
        expl = sig.get(a["categoria"], {}).get("explicacao", "Nao classificado; pesquisar o nome ou perguntar a TI.")
        linhas += (f"<tr class='{nivel(a['pontos'])}'><td>{nivel(a['pontos'])} ({a['pontos']})</td><td>{html.escape(a['categoria'])}</td>"
                   f"<td>{html.escape(a['tipo'])}</td><td>{html.escape(a['nome'])}</td><td>{html.escape(a['detalhe'][:160])}</td>"
                   f"<td>{html.escape('; '.join(a['razoes']))}</td><td>{html.escape(expl)}</td></tr>")
    nomes = sorted({a["nome"] for a in achados if a["categoria"] in ("bossware", "edr_antivirus", "gestao_dispositivos")})
    carta = CARTA.format(lista=", ".join(nomes) or "(indicar)", nome=getpass.getuser(), data=datetime.date.today().isoformat())
    pg = f"""<!doctype html><html lang="pt"><meta charset="utf-8"><title>Relatorio de transparencia</title>
<style>body{{font:14px sans-serif;margin:2em}}table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:4px;vertical-align:top}}
tr.ALERTA{{background:#fdd}}tr.REVER{{background:#ffe9b8}}tr.INFO{{background:#eef}}pre{{background:#f6f6f6;padding:1em;white-space:pre-wrap}}</style>
<h1>Relatorio de transparencia</h1><p>{datetime.datetime.now():%Y-%m-%d %H:%M} | {platform.platform()} | modo: {modo}</p>
<p><b>ALERTA {contagem['ALERTA']} | REVER {contagem['REVER']} | INFO {contagem['INFO']}</b></p>
<p>Uma correspondencia por nome e uma pista, nao uma prova. Antivirus/EDR e MDM sao normalmente legitimos; o que a lei exige e transparencia, finalidade e proporcionalidade, e que a monitorizacao nao seja usada para controlar o desempenho. Um resultado limpo nao garante ausencia de monitorizacao (por exemplo, registos do lado do servidor, VPN, proxy ou email nao sao visiveis aqui).</p>
<table><tr><th>Nivel</th><th>Categoria</th><th>Tipo</th><th>Nome</th><th>Detalhe</th><th>Porque</th><th>O que significa</th></tr>{linhas}</table>
<h2>Modelo de pedido de esclarecimento a empresa</h2><pre>{html.escape(carta)}</pre>
<p>Queixas: CNPD (dados pessoais) ou ACT (condicoes de trabalho). Este relatorio nao e aconselhamento juridico.</p></html>"""
    destino.write_text(pg, encoding="utf-8")
    return contagem

# ---------- CLI ----------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("comando", choices=["baseline", "scan", "triage", "atualizar"], help="baseline: guarda estado de referencia; scan: compara; triage: sem referencia")
    ap.add_argument("--assinaturas"); ap.add_argument("--saida", default="relatorio.html"); ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    HOME.mkdir(parents=True, exist_ok=True)
    if a.comando == "atualizar":
        ok, msg = atualizar_assinaturas(); print(msg); return 0 if ok else 1
    bfile = HOME / "baseline.json"
    factos = recolher()
    if a.comando == "baseline":
        bfile.write_text(json.dumps(sorted({chave(x) for x in factos})), encoding="utf-8")
        print(f"Referencia guardada ({len(factos)} factos) em {bfile}. Faz isto num equipamento que sabes estar limpo."); return 0
    sig = carregar_sig(a.assinaturas)
    base = json.loads(bfile.read_text(encoding="utf-8")) if a.comando == "scan" and bfile.exists() else None
    modo = "scan com referencia" if base is not None else "triage (sem referencia)"
    achados = aplicar_assinaturas(avaliar(factos, sig, base))
    c = gerar_relatorio(achados, sig, modo, Path(a.saida))
    if a.json:
        Path(a.saida).with_suffix(".json").write_text(json.dumps(achados, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{modo}: ALERTA {c['ALERTA']} | REVER {c['REVER']} | INFO {c['INFO']} -> {a.saida}")
    return 0

if __name__ == "__main__":
    sys.exit(main())


# ---------- assinatura digital (Windows, experimental) ----------
RE_EXE = re.compile(r'([A-Za-z]:[\\/][^"|]*?\.exe)', re.I)

def _caminho(a):
    m = RE_EXE.search(a["detalhe"])
    return m.group(1).strip() if m else ""

def aplicar_assinaturas(achados, limite=40):
    if SO != "Windows":
        return achados
    alvo = [a for a in achados if a["tipo"] in ("processo", "servico") and (a["categoria"] != "outro" or a["pontos"] >= 4)]
    caminhos = sorted({_caminho(a) for a in alvo if _caminho(a)})[:limite]
    if not caminhos:
        return achados
    lista = ",".join("'" + x.replace("'", "''") + "'" for x in caminhos)
    cmd = (f"@({lista})|ForEach-Object{{$s=Get-AuthenticodeSignature -LiteralPath $_ -ErrorAction SilentlyContinue;"
           "[pscustomobject]@{P=$_;S=[string]$s.Status;N=[string]$s.SignerCertificate.Subject}}|ConvertTo-Json -Compress")
    info = {r.get("P"): r for r in pj(ps(cmd))}
    for a in alvo:
        r = info.get(_caminho(a))
        if not r:
            continue
        if r.get("S") == "Valid":
            m = re.search(r"CN=([^,]+)", r.get("N") or "")
            a["razoes"].append("assinado digitalmente por " + (m.group(1) if m else "entidade desconhecida"))
        else:
            a["pontos"] += 2; a["razoes"].append(f"+2 sem assinatura digital valida ({r.get('S')})")
    return sorted(achados, key=lambda a: -a["pontos"])

# ---------- API simples para a interface ----------
def verificar():
    """Devolve (achados, sig). Modo triage, so leitura."""
    sig = carregar_sig()
    return aplicar_assinaturas(avaliar(recolher(), sig, None)), sig

def texto_pedido(achados):
    nomes = sorted({a["nome"] for a in achados if a["categoria"] in ("bossware", "edr_antivirus", "gestao_dispositivos")})
    return CARTA.format(lista=", ".join(nomes) or "(indicar)", nome=getpass.getuser(), data=datetime.date.today().isoformat())

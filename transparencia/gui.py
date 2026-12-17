"""Interface simples (Windows/macOS/Linux) para utilizadores sem conhecimentos tecnicos."""
import threading, tkinter as tk, webbrowser, tempfile
from tkinter import ttk, messagebox, filedialog
from pathlib import Path
from . import core

NOMES = {
    "bossware": ("Monitorização da tua atividade", "Programa feito para registar o que fazes (ecrã, aplicações, tempo). A empresa tem de te informar e não o pode usar para avaliar o teu desempenho."),
    "edr_antivirus": ("Segurança / antivírus", "Protege o computador. É normal, mas recolhe dados técnicos. Podes perguntar à empresa o que envia."),
    "gestao_dispositivos": ("Gestão do computador pela empresa", "Permite à empresa configurar e controlar o equipamento. Não é vigilância por si só."),
    "sensor": ("Câmara ou microfone em uso", "Uma aplicação está a usar a câmara ou o microfone agora (experimental). É normal numa videochamada; se não estás numa, investiga."),
    "outro": ("Outro", "Item novo ou desconhecido. Pergunta à equipa de informática o que é."),
}
COR = {"ALERTA": "#f8c9c9", "REVER": "#ffe9b8", "INFO": "#dfe9ff"}
ROT = {"ALERTA": "Atenção", "REVER": "Rever", "INFO": "Informação"}

class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Transparência – Estou a ser monitorizado?")
        self.geometry("900x640"); self.minsize(760, 520)
        self.achados = []; self.sig = {}
        pad = {"padx": 14, "pady": 6}
        ttk.Label(self, text="Estou a ser monitorizado no computador da empresa?", font=("Segoe UI", 16, "bold")).pack(anchor="w", **pad)
        ttk.Label(self, wraplength=840, justify="left", text=(
            "Esta ferramenta procura, só neste computador, programas de monitorização, segurança e gestão. "
            "Não altera nada, não precisa de administrador e não envia nenhum dado para a internet.")).pack(anchor="w", **pad)
        self.ok = tk.BooleanVar()
        ttk.Checkbutton(self, variable=self.ok, wraplength=840, text=(
            "Confirmo que este computador é meu ou que a política da empresa me permite fazer esta verificação.")).pack(anchor="w", **pad)
        self.upd = tk.BooleanVar()
        ttk.Checkbutton(self, variable=self.upd, wraplength=840, text=(
            "Procurar antes uma lista de programas mais recente (opcional: só descarrega, não envia nenhum dado e verifica a assinatura).")).pack(anchor="w", **pad)
        fr = ttk.Frame(self); fr.pack(fill="x", **pad)
        self.btn = ttk.Button(fr, text="Verificar este computador", command=self.iniciar); self.btn.pack(side="left")
        self.pb = ttk.Progressbar(fr, mode="indeterminate", length=220); self.pb.pack(side="left", padx=12)
        self.estado = ttk.Label(fr, text=""); self.estado.pack(side="left")
        self.banner = tk.Label(self, text="", font=("Segoe UI", 12, "bold"), anchor="w", justify="left", wraplength=840, padx=10, pady=8)
        self.banner.pack(fill="x", padx=14)
        cols = ("nivel", "tipo", "nome")
        self.tv = ttk.Treeview(self, columns=cols, show="headings", height=10)
        for c, t, w in (("nivel", "Importância", 110), ("tipo", "O que é", 280), ("nome", "Nome encontrado", 420)):
            self.tv.heading(c, text=t); self.tv.column(c, width=w, anchor="w")
        for n, cor in COR.items(): self.tv.tag_configure(n, background=cor)
        self.tv.pack(fill="both", expand=True, padx=14, pady=4)
        self.tv.bind("<<TreeviewSelect>>", self.detalhe)
        self.det = tk.Text(self, height=5, wrap="word", state="disabled", background="#f6f6f6"); self.det.pack(fill="x", padx=14, pady=4)
        fb = ttk.Frame(self); fb.pack(fill="x", **pad)
        self.b1 = ttk.Button(fb, text="Guardar relatório", command=self.guardar, state="disabled"); self.b1.pack(side="left")
        self.b2 = ttk.Button(fb, text="Copiar pedido de informação à empresa", command=self.copiar, state="disabled"); self.b2.pack(side="left", padx=8)
        ttk.Label(self, wraplength=840, foreground="#555", text=(
            "Uma correspondência por nome é uma pista, não uma prova, e um resultado limpo não garante que não haja monitorização "
            "(por exemplo, registos do servidor). Isto não é aconselhamento jurídico. Queixas: CNPD ou ACT.")).pack(anchor="w", padx=14, pady=4)

    def iniciar(self):
        if not self.ok.get():
            messagebox.showinfo("Confirmação necessária", "Marca primeiro a caixa de confirmação."); return
        self.btn.config(state="disabled"); self.pb.start(12); self.estado.config(text="A verificar… pode demorar até 1 minuto.")
        threading.Thread(target=self.trabalhar, daemon=True).start()

    def trabalhar(self):
        try:
            if self.upd.get():
                _, msg = core.atualizar_assinaturas()
                self.after(0, lambda: self.estado.config(text=msg))
            a, s = core.verificar(); self.after(0, lambda: self.mostrar(a, s))
        except Exception as e:
            self.after(0, lambda: self.erro(e))

    def erro(self, e):
        self.pb.stop(); self.btn.config(state="normal"); self.estado.config(text="")
        messagebox.showerror("Erro", f"Não foi possível concluir a verificação:\n{e}")

    def mostrar(self, achados, sig):
        self.pb.stop(); self.btn.config(state="normal"); self.estado.config(text="Concluído.")
        self.achados, self.sig = achados, sig
        self.tv.delete(*self.tv.get_children())
        self._ordem, vistos = [], set()
        for a in achados:
            if a["categoria"] == "outro" and a["pontos"] < 4:
                continue
            k = (a["categoria"], a["nome"].lower())
            if k in vistos:
                continue
            vistos.add(k); self._ordem.append(a)
            n = core.nivel(a["pontos"])
            self.tv.insert("", "end", iid=str(len(self._ordem)), tags=(n,),
                           values=(ROT[n], NOMES.get(a["categoria"], NOMES["outro"])[0], a["nome"]))
        nb = sum(1 for a in self._ordem if a["categoria"] == "bossware")
        ne = sum(1 for a in self._ordem if a["categoria"] in ("edr_antivirus", "gestao_dispositivos"))
        if nb:
            txt, cor = f"Foram encontrados {nb} programa(s) típicos de monitorização de atividade. Seleciona cada linha para perceber o que significa.", COR["ALERTA"]
        elif ne:
            txt, cor = f"Não foram encontrados programas típicos de monitorização de atividade, mas há {ne} de segurança ou gestão da empresa (normais).", COR["INFO"]
        else:
            txt, cor = "Não foram encontrados programas conhecidos. Isto não garante que não haja monitorização.", "#dff5df"
        self.banner.config(text=txt, bg=cor)
        self.b1.config(state="normal"); self.b2.config(state="normal")

    def detalhe(self, _):
        sel = self.tv.selection()
        if not sel: return
        a = self._ordem[int(sel[0]) - 1]
        t = NOMES.get(a["categoria"], NOMES["outro"])
        txt = f"{a['nome']}\n{t[0]}: {t[1]}\nPorquê: {'; '.join(a['razoes'])}"
        self.det.config(state="normal"); self.det.delete("1.0", "end"); self.det.insert("end", txt); self.det.config(state="disabled")

    def guardar(self):
        p = filedialog.asksaveasfilename(defaultextension=".html", initialfile="relatorio_transparencia.html", filetypes=[("Relatório", "*.html")])
        if not p: return
        core.gerar_relatorio(self.achados, self.sig, "triage (sem referencia)", Path(p))
        webbrowser.open(Path(p).as_uri())

    def copiar(self):
        self.clipboard_clear(); self.clipboard_append(core.texto_pedido(self.achados))
        messagebox.showinfo("Copiado", "O pedido de informação foi copiado. Cola-o num email para a empresa.")

def main():
    App().mainloop()

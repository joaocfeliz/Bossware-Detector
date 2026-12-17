from transparencia import core

SIG = core.carregar_sig()

def cls(tipo, nome, det=""):
    return core.avaliar([core.f(tipo, nome, det)], SIG, None)

def test_bossware_alerta():
    a = cls("processo", "Teramind.Agent.exe")
    assert a and a[0]["categoria"] == "bossware" and core.nivel(a[0]["pontos"]) == "ALERTA"

def test_panda_e_info():
    a = cls("servico", "PSUAService", "Panda Security User Agent")
    assert a and a[0]["categoria"] == "edr_antivirus" and core.nivel(a[0]["pontos"]) == "INFO"

def test_dns_bossware():
    assert cls("dns", "api.hubstaff.com")[0]["categoria"] == "bossware"

def test_nome_curto_nao_apanha_substrings():
    assert not cls("processo", "essential.exe")

def test_vss_nao_alerta():
    assert not cls("servico", "VSS", "Volume Shadow Copy")

def test_pedido_menciona_artigo():
    assert "20" in core.texto_pedido([])


def test_sensor_em_uso_rever():
    a = core.avaliar([core.f("camara_microfone", "chrome.exe", "camara em uso agora (x)")], SIG, None)
    assert a[0]["categoria"] == "sensor" and core.nivel(a[0]["pontos"]) == "REVER"

PATH = "C:\\x\\a.exe"

def _fake(status, nome=""):
    import json
    return lambda cmd: json.dumps([{"P": PATH, "S": status, "N": nome}])

def test_assinatura_sem_valida_soma(monkeypatch):
    monkeypatch.setattr(core, "SO", "Windows")
    monkeypatch.setattr(core, "ps", _fake("NotSigned"))
    a = core.avaliar([core.f("processo", "teramind", PATH)], SIG, None)
    antes = a[0]["pontos"]
    assert core.aplicar_assinaturas(a)[0]["pontos"] == antes + 2

def test_assinatura_valida_nao_soma(monkeypatch):
    monkeypatch.setattr(core, "SO", "Windows")
    monkeypatch.setattr(core, "ps", _fake("Valid", "CN=Acme Corp, O=Acme"))
    a = core.avaliar([core.f("processo", "teramind", PATH)], SIG, None)
    antes = a[0]["pontos"]; a = core.aplicar_assinaturas(a)
    assert a[0]["pontos"] == antes and "Acme Corp" in " ".join(a[0]["razoes"])

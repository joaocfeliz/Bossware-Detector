"""Atualizacao OPCIONAL e VERIFICADA da lista de assinaturas.

- So DESCARREGA (pedido GET simples); nao envia versao, nome, sistema nem qualquer dado do utilizador.
- Aceita a lista apenas se a assinatura Ed25519 for valida (chave publica embutida abaixo)
  e se o numero de serie for superior ao da lista atual (anti-retrocesso).
- Nunca atualiza o codigo do programa; so dados.
- Se algo falhar, continua a usar a lista que ja existe."""
import base64, json, urllib.request
from pathlib import Path

# Preencher pelos mantenedores: endereco do repositorio e chave publica (ver tools/gerar_chaves.py).
URL_BASE = "https://github.com/OWNER/transparencia-scan/releases/latest/download/"
PUBKEY_B64 = ""  # vazio = atualizacoes desativadas
LIMITE_BYTES = 1_000_000
NOME, NOME_SIG = "assinaturas.json", "assinaturas.json.sig"

def _cripto():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
        return Ed25519PublicKey, InvalidSignature
    except Exception:
        return None, None

def verificar(dados, sig_b64, pubkey_b64):
    Pub, Inv = _cripto()
    if not Pub or not pubkey_b64:
        return False
    try:
        Pub.from_public_bytes(base64.b64decode(pubkey_b64)).verify(base64.b64decode(sig_b64), dados)
        return True
    except (Inv, ValueError, Exception):
        return False

def _serial(dados):
    try:
        return int(json.loads(dados.decode("utf-8")).get("serial", 0))
    except Exception:
        return -1

def _fetch(url):
    if not url.lower().startswith("https://"):
        raise ValueError("apenas HTTPS")
    with urllib.request.urlopen(url, timeout=15) as r:
        d = r.read(LIMITE_BYTES + 1)
    if len(d) > LIMITE_BYTES:
        raise ValueError("ficheiro demasiado grande")
    return d

def atualizar(serial_atual, home, fetch=None, pubkey=None, url_base=None):
    """Devolve (ok, mensagem). Nunca levanta excecoes."""
    fetch = fetch or _fetch
    pubkey = PUBKEY_B64 if pubkey is None else pubkey
    base = url_base or URL_BASE
    if not pubkey or "OWNER" in base and url_base is None:
        return False, "Atualizacoes ainda nao configuradas neste programa."
    if _cripto()[0] is None:
        return False, "Falta o componente de verificacao; mantem-se a lista atual."
    try:
        dados, sig = fetch(base + NOME), fetch(base + NOME_SIG)
    except Exception as e:
        return False, f"Sem ligacao ou lista indisponivel; mantem-se a lista atual ({type(e).__name__})."
    if not verificar(dados, sig, pubkey):
        return False, "Assinatura invalida: a lista descarregada foi rejeitada."
    novo = _serial(dados)
    if novo <= serial_atual:
        return True, f"Ja tens a lista mais recente (serie {serial_atual})."
    home = Path(home); home.mkdir(parents=True, exist_ok=True)
    (home / NOME).write_bytes(dados); (home / NOME_SIG).write_bytes(sig)
    return True, f"Lista atualizada para a serie {novo}."

def lista_em_cache(home, serial_min, pubkey=None):
    """Devolve a lista em cache se a assinatura for valida e a serie superior; senao None."""
    pubkey = PUBKEY_B64 if pubkey is None else pubkey
    try:
        home = Path(home)
        dados, sig = (home / NOME).read_bytes(), (home / NOME_SIG).read_bytes()
        if verificar(dados, sig, pubkey) and _serial(dados) > serial_min:
            return json.loads(dados.decode("utf-8"))
    except Exception:
        pass
    return None

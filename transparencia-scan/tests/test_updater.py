import base64, json
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
from transparencia import updater

K = Ed25519PrivateKey.generate()
PUB = base64.b64encode(K.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()

def lista(serial):
    return json.dumps({"serial": serial, "categorias": {}}).encode()

def assinar(d):
    return base64.b64encode(K.sign(d))

def fake(dados, sig):
    return lambda url: sig if url.endswith(".sig") else dados

def test_aceita_valida(tmp_path):
    d = lista(5)
    ok, _ = updater.atualizar(1, tmp_path, fetch=fake(d, assinar(d)), pubkey=PUB, url_base="https://x/")
    assert ok and updater.lista_em_cache(tmp_path, 1, PUB)["serial"] == 5

def test_rejeita_adulterada(tmp_path):
    d = lista(5); sig = assinar(d)
    ok, msg = updater.atualizar(1, tmp_path, fetch=fake(lista(6), sig), pubkey=PUB, url_base="https://x/")
    assert not ok and "invalida" in msg and updater.lista_em_cache(tmp_path, 1, PUB) is None

def test_rejeita_retrocesso(tmp_path):
    d = lista(2)
    ok, msg = updater.atualizar(3, tmp_path, fetch=fake(d, assinar(d)), pubkey=PUB, url_base="https://x/")
    assert ok and updater.lista_em_cache(tmp_path, 3, PUB) is None

def test_sem_chave_desativado(tmp_path):
    ok, msg = updater.atualizar(1, tmp_path, pubkey="")
    assert not ok

def test_cache_com_chave_errada_ignorada(tmp_path):
    d = lista(9)
    updater.atualizar(1, tmp_path, fetch=fake(d, assinar(d)), pubkey=PUB, url_base="https://x/")
    outra = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode()
    assert updater.lista_em_cache(tmp_path, 1, outra) is None

def test_falha_de_rede_nao_rebenta(tmp_path):
    def mau(url): raise OSError("sem rede")
    ok, msg = updater.atualizar(1, tmp_path, fetch=mau, pubkey=PUB, url_base="https://x/")
    assert not ok and "mantem-se" in msg

def test_so_https():
    with pytest.raises(ValueError):
        updater._fetch("http://x/a")

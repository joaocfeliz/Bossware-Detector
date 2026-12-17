"""Mantenedores: assina a lista. Uso: SIGNING_KEY=<privada> python tools/assinar_lista.py transparencia/assinaturas.json"""
import base64, os, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
ficheiro = sys.argv[1]
k = Ed25519PrivateKey.from_private_bytes(base64.b64decode(os.environ["SIGNING_KEY"]))
dados = open(ficheiro, "rb").read()
open(ficheiro + ".sig", "wb").write(base64.b64encode(k.sign(dados)))
print("Assinado:", ficheiro + ".sig")

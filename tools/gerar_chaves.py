"""Mantenedores: gera o par de chaves Ed25519. Guarda a chave PRIVADA em segredo (secret SIGNING_KEY);
coloca a chave PUBLICA em transparencia/updater.py (PUBKEY_B64)."""
import base64
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as s
k = Ed25519PrivateKey.generate()
print("PRIVADA:", base64.b64encode(k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption())).decode())
print("PUBLICA:", base64.b64encode(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)).decode())

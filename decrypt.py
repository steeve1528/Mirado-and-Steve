import base64, json, time, os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from verify import verify_signature

CACHE_FILE = "nonce_cache.txt"
MAX_DELAY = 30 # secondes

def decrypt_message(packet: dict, private_key, sender_pub_key) -> str:

    # ① Vérifier timestamp (anti-replay)
    now = int(time.time())
    if abs(now - packet["timestamp"]) > MAX_DELAY:
        raise ValueError("Message expiré (replay détecté)")

    # ② Vérifier si nonce déjà utilisé
    nonce_b64 = packet["nonce"]

    if os.path.exists(CACHE_FILE):
        with open(CACHE_FILE, "r") as f:
            used_nonces = f.read().splitlines()
    else:
        used_nonces = []

    if nonce_b64 in used_nonces:
        raise ValueError("Replay attack détectée (nonce déjà utilisé)")

    # ③ Reconstruire données signées
    raw = json.dumps(
        {k: packet[k] for k in ["enc_aes_key","nonce","ciphertext","timestamp"]}
    ).encode()

    # ④ Vérifier signature AVANT déchiffrement
    if not verify_signature(raw, packet['signature'], sender_pub_key):
        raise ValueError('Signature invalide — message rejeté.')

    # ⑤ Déchiffrer clé AES
    aes_key = private_key.decrypt(
        base64.b64decode(packet['enc_aes_key']),
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None))

    # ⑥ Déchiffrer message
    aesgcm = AESGCM(aes_key)
    nonce = base64.b64decode(packet['nonce'])
    ciphertext = base64.b64decode(packet['ciphertext'])

    message = aesgcm.decrypt(nonce, ciphertext, None).decode()

    # ⑦ Sauvegarder nonce utilisé
    with open(CACHE_FILE, "a") as f:
        f.write(nonce_b64 + "\n")

    return message
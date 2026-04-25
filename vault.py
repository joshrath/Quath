import json
import os
from cryptography.fernet import Fernet
import keyring

class SecretVault:
    def __init__(self):
        self.key_name = "MegaVaultMasterKey"
        self.vault_file = "secrets.vault"
        self.master_key = self._get_or_create_master_key()
        self.cipher = Fernet(self.master_key)
        self.secrets = self._load_vault()

    def _get_or_create_master_key(self):
        key = keyring.get_password("MegaVault", self.key_name)
        if not key:
            key = Fernet.generate_key().decode()
            keyring.set_password("MegaVault", self.key_name, key)
        return key.encode()

    def _load_vault(self):
        if os.path.exists(self.vault_file):
            with open(self.vault_file, "rb") as f:
                encrypted = f.read()
                return json.loads(self.cipher.decrypt(encrypted).decode())
        return {}

    def save(self):
        encrypted = self.cipher.encrypt(json.dumps(self.secrets).encode())
        with open(self.vault_file, "wb") as f:
            f.write(encrypted)

    def add(self, name, value):
        self.secrets[name] = value
        self.save()
        print(f"✅ Saved: {name}")

    def get(self, name):
        return self.secrets.get(name, "Not found")

    def list(self):
        return list(self.secrets.keys())

vault = SecretVault()

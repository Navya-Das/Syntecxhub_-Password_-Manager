import json
import os
import base64
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet

FILENAME = "passwords.dat"
SALT_FILE = "salt.bin"

# ----- Key Derivation -----
def derive_key(master_password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
        backend=default_backend()
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode()))

# ----- Encryption / Decryption -----
def encrypt_data(key, data):
    f = Fernet(key)
    return f.encrypt(data.encode())

def decrypt_data(key, encrypted_data):
    f = Fernet(key)
    return f.decrypt(encrypted_data).decode()

# ----- Load / Save Passwords -----
def save_passwords(filename, key, data):
    encrypted = encrypt_data(key, json.dumps(data))
    with open(filename, "wb") as f:
        f.write(encrypted)

def load_passwords(filename, key):
    if not os.path.exists(filename):
        return {"accounts": []}
    with open(filename, "rb") as f:
        encrypted = f.read()
    decrypted = decrypt_data(key, encrypted)
    return json.loads(decrypted)

# ----- Account Operations -----
def add_account(passwords, site, username, password):
    passwords["accounts"].append({"site": site, "username": username, "password": password})

def get_account(passwords, site):
    for acc in passwords["accounts"]:
        if acc["site"].lower() == site.lower():
            return acc
    return None

def delete_account(passwords, site):
    passwords["accounts"] = [acc for acc in passwords["accounts"] if acc["site"].lower() != site.lower()]

def search_accounts(passwords, query):
    return [acc for acc in passwords["accounts"] if query.lower() in acc["site"].lower()]

# ----- Main Program -----
def main():
    # Load or create salt
    if os.path.exists(SALT_FILE):
        with open(SALT_FILE, "rb") as f:
            salt = f.read()
    else:
        salt = os.urandom(16)
        with open(SALT_FILE, "wb") as f:
            f.write(salt)

    master_password = input("Enter master password: ")
    key = derive_key(master_password, salt)
    passwords = load_passwords(FILENAME, key)

    while True:
        print("\n--- Password Manager ---")
        print("1. Add account")
        print("2. Retrieve account")
        print("3. Delete account")
        print("4. Search accounts")
        print("5. Exit")
        choice = input("Choose option: ")

        if choice == "1":
            site = input("Site: ")
            username = input("Username: ")
            password = input("Password: ")
            add_account(passwords, site, username, password)
            save_passwords(FILENAME, key, passwords)
            print("Account added!")

        elif choice == "2":
            site = input("Site to retrieve: ")
            acc = get_account(passwords, site)
            if acc:
                print(f"Site: {acc['site']}\nUsername: {acc['username']}\nPassword: {acc['password']}")
            else:
                print("Account not found!")

        elif choice == "3":
            site = input("Site to delete: ")
            delete_account(passwords, site)
            save_passwords(FILENAME, key, passwords)
            print("Account deleted if existed.")

        elif choice == "4":
            query = input("Search query: ")
            results = search_accounts(passwords, query)
            if results:
                for acc in results:
                    print(f"{acc['site']} - {acc['username']}")
            else:
                print("No matching accounts.")

        elif choice == "5":
            print("Exiting...")
            break
        else:
            print("Invalid choice. Try again.")

if __name__ == "__main__":
    main()
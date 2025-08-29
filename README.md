# 🔐 Secure Chat (E2E, Tkinter)

A simple end-to-end encrypted chat application built with **Python**, **Tkinter**, and **PyCryptodome**.  
Communication is relayed through a lightweight server, while peers exchange RSA public keys and establish a secure **AES-256-GCM** session key for message encryption.

---

## 📦 Requirements

- Python 3.8+
- [PyCryptodome](https://pypi.org/project/pycryptodome/) >= 3.20.0

Install dependencies:

```bash
pip install -r requirements.txt

requirements.txt:
pycryptodome>=3.20.0

📂 Project Structure

secure-app-tkinter/
│── client_tk.py        # Tkinter-based chat client
│── relay_server.py     # Relay server for forwarding messages
│── crypto_utils.py     # Cryptographic utilities (RSA, AES-GCM)
│── requirements.txt    # Dependencies
│── screenshots/        # Demo screenshots
│── .gitignore

▶️ Usage
1. Start the relay server

Run the server (e.g., on port 5000):

python relay_server.py --host 0.0.0.0 --port 5000


You should see:

[+] Relay listening on 0.0.0.0:5000

2. Start chat clients

Open two terminals (or run on two machines).

Example: Alice
python client_tk.py


Name: Alice

Room: test

Host: 127.0.0.1

Port: 5000

Example: Bob
python client_tk.py


Name: Bob

Room: test

Host: 127.0.0.1

Port: 5000

🔑 How It Works

1.Relay server forwards JSON messages between peers in the same room.

2.Key exchange:

* Each client generates an RSA keypair.

* Public keys are exchanged via the relay.

* One peer sends a random AES session key, encrypted with RSA-OAEP.

3.Secure session:

* Both sides now share an AES-256-GCM key.

* Messages are encrypted/decrypted before being displayed.

📸 Screenshots
screenshots/Terminal.png
screenshots/Client window(1) named-Alice.png
screenshots/Client window(2) named-Bob.png

⚠️ Disclaimer

This project is for educational purposes only.
Not intended for production use.
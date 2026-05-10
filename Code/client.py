import requests
from urllib import request as urlrequest
from cryptography.hazmat.primitives import serialization, hashes
import json
from pathlib import Path
import sys
import os

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

#   Define the base URL of the server
BASE_URL = "http://127.0.0.1:5000"

server_pk_pem = None

#   Get and cache server Public Key
def get_server_pk_pem():
    global server_pk_pem
    if server_pk_pem is not None: #already have it
        return server_pk_pem
    with urlrequest.urlopen(f"{BASE_URL}/pk") as resp:
        pem = resp.read().decode("utf-8")
    server_pk_pem = pem
    return pem

#   ECDH key exchange
def derive_shared_secret():
    # Load server's public key
    server_pem = get_server_pk_pem()
    server_pub = serialization.load_pem_public_key(server_pem.encode("utf-8"))

    # Generate a new private key just session
    client_priv = ec.generate_private_key(ec.SECP256R1())
    client_pub = client_priv.public_key()

    # Derive shared secret
    secret = client_priv.exchange(ec.ECDH(), server_pub)
    print("Derived shared secret:", secret.hex()[:32], "\b...")  # preview

    return secret, client_pub

#   Turn ECDH secret into 256-bit AES key
def kdf_to_aes_key(shared_secret):
    hkdf = HKDF(algorithm = hashes.SHA256(), length = 32, salt = None, info = b"ballot")
    return hkdf.derive(shared_secret)

#   AES encrypt plaintext. Returns nonce & ciphertext
def encrypt_ballot(shared_secret, plaintext):
    key = kdf_to_aes_key(shared_secret)
    aes = AESGCM(key)
    nonce = os.urandom(12) #12 bytes
    ciphertext = aes.encrypt(nonce, plaintext, None)
    return nonce.hex(), ciphertext.hex()


#   Take as input a voter ID and loads the voter's private key from a PEM file.
#   This key is used to sign the vote before submission.
def load_private_key(voter_id):

    db_path = Path("public_keys.json")
    if not db_path.exists():
        raise FileNotFoundError("public_keys.json not found. Please run the registrar first and try again")

    with db_path.open("r", encoding = "utf-8") as f:
        pubDb = json.load(f)
    if voter_id not in pubDb:
        raise ValueError(f"{voter_id} is not eligible to vote.")

    priv_key_dir = Path("private_keys")
    fileName = priv_key_dir/f"private_{voter_id}.pem"
    with open (fileName, "rb") as f:
        data = f.read()
        key = serialization.load_pem_private_key(data, password = None)
    return key

#   Function to sign the vote. 
#   Convert signature to hex string for transmission
def sign_vote(voter_id, candidate):
    key = load_private_key(voter_id)
    message = f"{voter_id} -> {candidate}".encode("utf-8")
    sign = key.sign(message, ec.ECDSA(hashes.SHA256()))
    return sign.hex() #turns binary to hex string

#   Fetch the status of the server.
def fetch_status(voter_id):
    try:
        r = requests.get(f"{BASE_URL}/status", timeout=5)
    except Exception as e:
        print("Server could not be reached", e)
        return
    
    print("\nServer status:")
    print(r.text)
    print()
    main_menu(voter_id)


#   Function to send a vote
#   Retrieve status of election. If the election is not open, or the election status cannot be retrieved, 
#   Generate a signature using the signing function
#   Prepare the headers and JSON payload
#   Include voter ID, candidate name, and signature in the payload.
#   Print the payload for testing purposes.
#   Send a POST request to the /vote endpoint and raise an error if the server responds with a failure code (e.g. 400 or 500)
#   Print the server's response
def send_vote(voter_id, candidate):
    url = f"{BASE_URL}/vote"

    try:
        #derive shared secret and key
        secret, client_pub = derive_shared_secret()

        #create and encrypt ballot
        ballot_text = f"{voter_id} -> {candidate}".encode("utf-8")
        nonce_hex, ciphertext_hex = encrypt_ballot(secret, ballot_text)
        
        #convert to pem
        client_pub_pem = client_pub.public_bytes(encoding = serialization.Encoding.PEM, format = serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")
        #sign
        sign_hex = sign_vote(voter_id, candidate)
    except ValueError as e:
        print (e)
        return
    
    payload = {
        # "voter_id": voter_id,
        # "candidate": candidate,
        "signature": sign_hex,
        "client_pub": client_pub_pem,
        "nonce": nonce_hex,
        "ciphertext": ciphertext_hex
        }
    vote = requests.post(url, json = payload, timeout = 5)
    if vote.status_code == 200:
        print(vote.text)
    else:
        print("Server reply: ", vote.text)
    if vote.text == "Election is closed. No more votes will be accepted.":
        return 0 #vote rejected
    else:
        return 1 #vote accepted


#   Fetch current vote results
#   Return the result only if the election status is "closed".
def fetch_results():
    url = f"{BASE_URL}/results"
    try:
        results = requests.get(url, timeout = 5)
    except Exception as e:
        print("Server could not be reached:", e)
        return
    if results.status_code == 200:
        try:
            data = results.json()
            print("\nFinal vote tally: ")
            for name, votes in data["results"].items():
                print(f" > {name}: {votes}")
        except Exception:
            print("\nServer replied:")
            print(results.text)
            print()
    else:
        print("\nServer says:")
        print(results.text)
        print()

#   Simple command line interface functions
def system_login():
    voter_id = input("Please enter your voter ID: ")

    try:
        load_private_key(voter_id)
        print(f"Welcome, {voter_id}!")
        print()
        return voter_id
    except ValueError as e:
        print (e)
        return None
    except FileNotFoundError:
        print("Sorry, no private key found for that voter ID.")
        return None

def main_menu_login():
    voter_id = system_login()
    if not voter_id:
        print("Login failed")
        exit()
    print(f"{voter_id}, please enter the number for your choice:")
    print("^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^ ^")
    print("1: Vote for a candidate")
    print("2: View results")
    print("3: View election status")
    print("4: Quit")
    mm_choice = input().strip()

    if mm_choice not in ("1", "2", "3", "4"):
        print("Invalid input. Please enter only the corresponding number.")
        main_menu(voter_id)
    elif mm_choice == "1":
        voting_menu(voter_id)
        return
    elif mm_choice == "2":
        results_screen(voter_id)
    elif mm_choice == "3":
        fetch_status(voter_id)
    elif mm_choice == "4":
        print("Goodbye!")
        sys.exit()

def main_menu(voter_id):
    print(f"{voter_id}, please enter the number for your choice:")
    print("^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^")
    print("1: Vote for a candidate")
    print("2: View results")
    print("3: View election status")
    print("4: Quit")
    mm_choice = input().strip()

    if mm_choice not in ("1", "2", "3", "4"):
        print("Invalid input. Please enter only the corresponding number.")
        main_menu(voter_id)
    elif mm_choice == "1":
        voting_menu(voter_id)
        return
    elif mm_choice == "2":
        results_screen(voter_id)
    elif mm_choice == "3":
        fetch_status(voter_id)
    elif mm_choice == "4":
        print("Goodbye!")
        sys.exit()

def voting_menu(voter_id):
    print("Enter the letter of your candidate choice:")
    print("^v^v^v^v^v^v^v^v^v^v^v^v^v^v^v^v^v^v^v^v^v^")
    print("A: Vote for Alice")
    print("B: Vote for Bob")
    print("C: Vote for Charlie")
    candy = input().strip()
    

    if candy not in ("A", "B", "C"):
        print("Invalid input. Please enter only the corresponding letter. Your vote matters!")
        voting_menu()
    elif candy == "A":
        send_vote(voter_id, "Alice")
    elif candy == "B":
        send_vote(voter_id, "Bob")
    elif candy == "C":
        send_vote(voter_id, "Charlie")
    print("Thank you for your making your voice heard!\n")
    main_menu(voter_id)

def results_screen(voter_id):
    # print("Here are the current results of the poll:")
    fetch_results()
    main_menu(voter_id)


if __name__ == "__main__":

    print()
    print("Welcome to the remote voting system!")
    print(">>================================<<")
    main_menu_login()
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from threading import Lock

#   Threading lock to protect concurrent access to shared data and a simple shared state container with an initial value of CLOSED.
#   Admin access token
election_open = False
lock = Lock()
ADMIN_TOKEN = "very-very-secret-secret"

#   Dictionary to store vote counts for each candidate. Held in memory and updated as votes are received.
#   Accept votes for three candidates: Alice, Bob and Charlie.
#   Store set of voters who have voted to prevent replay or multiple votes
candidates = {"Alice": 0, "Bob": 0, "Charlie":0}
allowed = set(candidates.keys())
voted = set()

# ECDH keypair for decrypting ballots (public shared via /pk)
SERVER_ECDH_PRIV = ec.generate_private_key(ec.SECP256R1())
SERVER_ECDH_PUB_PEM = SERVER_ECDH_PRIV.public_key().public_bytes(encoding=serialization.Encoding.PEM, format = serialization.PublicFormat.SubjectPublicKeyInfo).decode("utf-8")

#   Empty list to hold incoming ballots. 
ballots = []

#Turn ECDH secret into 256-bit AES key
def kdf_to_aes_key(shared_secret):
    hkdf = HKDF(algorithm = hashes.SHA256(), length = 32, salt = None, info = b"ballot")
    return hkdf.derive(shared_secret)

def decrypt_ballot(shared_secret, nonce_hex, ciphertext_hex):
    key = kdf_to_aes_key(shared_secret)
    aes = AESGCM(key)
    nonce = bytes.fromhex(nonce_hex)
    ciphertext = bytes.fromhex(ciphertext_hex)
    return aes.decrypt(nonce, ciphertext, None)
    

#   Load the public key for a given voter ID from the registrar's database.
#   This key is used to verify the signature on the submitted vote.
def load_public_key(voter_id):
    p_keysPath = Path("public_keys.json")
    if not p_keysPath.exists():
        raise FileNotFoundError(f"{p_keysPath} not found. Please run the registar first")
    
    with p_keysPath.open("r", encoding = "utf-8") as f:
        public_keys = json.load(f)

    #check eligibility
    pem_text = public_keys.get(voter_id)
    if pem_text is None:
        raise ValueError(f"{voter_id} is not eligible to vote.")
    
    #convert
    pem_bytes = pem_text.encode("utf-8")
    public_key = serialization.load_pem_public_key(pem_bytes)
    return public_key

#   Custom request handler class to manage incoming HTTP requests.
#   Handles POST requests.
class MyHTTPHandler(BaseHTTPRequestHandler):


#   Sends a HTTP response to the client.
    def respond(self, status_code: int, message: str, content_type):
        body = message.encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


#   Checks that the incoming request contains JSON data. 
#   Accept votes only when election is open.
#   Extract the candidate name and validate that the candidate is in the allowed list, or return error
#   Check for any missing fields in the JSON data. Return an error response if any fields are missing. 
#   Verify the signature. 
#   If the candidate is in the allowed list, there are no missing fields, and the signature verifies, increment the vote count for that candidate and return a success message.
    def do_POST(self):

        global election_open
        #voting open
        if self.path == "/open":
            token = self.headers.get("Admin-Token", "")
            if token != ADMIN_TOKEN:
                self.respond(401, "Unauthorised!", "text/plain")
                return
            with lock:
                election_open = True
            statusMessage = "Election is now open!"
            self.respond(200, statusMessage, "text/plain")
            return
        #voting closed
        if self.path == "/close":
            token = self.headers.get("Admin-Token", "")
            if token != ADMIN_TOKEN:
                self.respond(401, "Unauthorised!", "text/plain")
                return
            with lock:
                election_open = False
            statusMessage = "Election is now closed."
            self.respond(200, statusMessage, "text/plain")
            return
        
        # Handle ECDH handshake - client sending pubKey
        if self.path == "/handshake":
            length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(length)
            try:
                client_pem = body.decode("utf-8")
                client_pub = serialization.load_pem_public_key(client_pem.encode("utf-8"))
                shared_secret = SERVER_ECDH_PRIV.exchange(ec.ECDH(), client_pub)
                print("Server derived shared secret:", shared_secret.hex()[:32], "\b...")
                self.respond(200, "Shared secret established", "text/plain")
            except Exception as e:
                self.respond(400, f"Handshake failed: {e}", "text/plain")
            return

        if self.path == "/vote":
            length = int(self.headers.get("Content-Length", 0)) #zero if nothing
            body = self.rfile.read(length) #rfile = raw incoming data
            text = body.decode("utf-8")

            #check is json
            if self.headers.get("Content-Type") != "application/json":
                self.send_response(415) #415 = Unsupported media type
                self.end_headers()
                self.wfile.write(b"Expected Content-Type: application/json")
                return
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                self.send_response(400)
                self.end_headers()
                self.wfile.write(b"Format not in JSON")
                return

            if not election_open:
                statusMessage = "Election is closed. No more votes will be accepted."
                self.respond(400, statusMessage, "text/plain")
                return

            #check all json fields present
            #required_json = {"voter_id", "candidate", "signature"}
            # if "voter_id" not in data:
            #     self.send_response(400)
            #     self.end_headers()
            #     self.wfile.write(b"Missing field: voter_id")
            #     return
            # if "candidate" not in data:
            #     self.send_response(400)
            #     self.end_headers()
            #     self.wfile.write(b"Missing field: candidate")
            #     return
            # if "signature" not in data:
            #     self.send_response(400)
            #     self.end_headers()
            #     self.wfile.write(b"Missing field: signature")
            #     return

            #check all json fields present NEW encrypted
            for field in ("client_pub", "nonce", "ciphertext", "signature"):
                if field not in data:
                    self.respond(400, f"Missing field: {field}", "text/plain")
                    return
                
            # Decrypt ballot and parse "<voter_id> -> <candidate>"
            try:
                client_pub = serialization.load_pem_public_key(data["client_pub"].encode("utf-8"))
                shared_secret = SERVER_ECDH_PRIV.exchange(ec.ECDH(), client_pub)
                decrypted = decrypt_ballot(shared_secret, data["nonce"], data["ciphertext"])

                decrypted_text = decrypted.decode("utf-8")
                voter_id, candidate = decrypted_text.split(" -> ", 1)
            except Exception as e:
                self.respond(400, f"Decryption failed: {e}", "text/plain")
                return

            signature_hex = data["signature"]

            
            # voter_id = data["voter_id"]
            # candidate = data["candidate"]
            # signature_hex = data["signature"]

            #check candy is valid
            # candidate = data.get("candidate")
            if candidate not in allowed:
                message = "Unknown candidate. Please vote for a real one..."
                self.respond(400, message, "text/plain")
                return
            
            #verify signature
            pub_key = load_public_key(voter_id)
            msg_bytes = f"{voter_id} -> {candidate}".encode("utf-8")
            try:
                sign_bytes = bytes.fromhex(signature_hex)
            except ValueError:
                # If not hex
                self.respond(400, "Invalid signature format: expected hex", "text/plain")
                return
            try:
                pub_key.verify(sign_bytes, msg_bytes, ec.ECDSA(hashes.SHA256()))
            except InvalidSignature:
                self.respond(400, "Invalid signature", "text/plain")
                return

            #add voter to seen list or deny vote
            with lock:
                if voter_id in voted:
                    self.respond(400, "You have already voted!", "text/plain")
                    return
                voted.add(voter_id)
            
            #all good
            candidates[candidate] += 1
            print(f"Vote received for {candidate}")
            message = f"\nYou voted for {candidate}!"
            ballots.append({"voter_id": voter_id, "candidate": candidate, "signature": signature_hex})
            print(candidates)
            self.respond(200, message, "text/plain")
        else:
            self.send_response(404)
            self.end_headers()


#   Handles GET requests used to retrieve the current vote results. 
#   Retrieve the current election status and only return the result if the election is closed. 
#   Check that the request is targeting the /results endpoint and respond with the current vote tally in JSON format.
#   Admin only /ballots endpoint to view ballots
    def do_GET(self):

        if self.path == "/status":
            if election_open:
                message = "Election is open."
            else:
                message = "Election is now closed"
            self.send_response(200)
            self.end_headers()
            self.wfile.write(message.encode("utf-8"))
            return

        if self.path == "/results":
            
            # only show results when CLOSED
            if election_open:
                message = b"Sorry. Results are not available while the election is still open."
                self.send_response(403)  # Forbidden code
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(message)))
                self.end_headers()
                self.wfile.write(message)
                return

            payload = {"results": candidates}
            body = json.dumps(payload, indent = 4, sort_keys = True).encode("utf-8")

            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8") #Returning text in json
            self.send_header("Content-Length", str(len(body))) #Tell browser how long the body is (bytes)
            self.end_headers()
            #send actual text
            self.wfile.write(body)

        # ADMIN ONLY - Ballots endpoint
        if self.path == "/ballots":
            token = self.headers.get("Admin-Token", "")
            # Not admin
            if token != ADMIN_TOKEN:
                self.respond(401, "You aren't an admin! Nice try.", "text/plain")
                return
            # Is admin
            payload = {"Ballots": ballots}
            body = json.dumps(payload, indent = 2, sort_keys=True)
            self.respond(200, body, "application/json")
            return

        # Serve the ECDH public key
        if self.path == "/pk":
            body = SERVER_ECDH_PUB_PEM
            self.respond(200, body, "text/plain")
            return
        
        else:
            self.send_response(404)
            self.end_headers()


#   Set up and runs the HTTP server.
#   Bindind to localhost on port 5000.
#   Run until manually stopped. 
def run ():
    server_address = ("127.0.0.1", 5000)
    httpd = HTTPServer(server_address, MyHTTPHandler)
    print(f"Server live on http://{server_address[0]}:{server_address[1]}")
    httpd.serve_forever()

if __name__ == "__main__":
    run()
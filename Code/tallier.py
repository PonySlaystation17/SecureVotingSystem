import json
from urllib import request, error
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import ec

SERVER_URL = "http://127.0.0.1:5000"
ADMIN_TOKEN = "very-very-secret-secret"

def get_status():
    req = request.Request(f"{SERVER_URL}/status", method = "GET")
    with request.urlopen(req) as resp:
        return resp.read().decode("utf-8")
    
def get_ballots():
    #Admin only
    req = request.Request(f"{SERVER_URL}/ballots", method = "GET", headers = {"Admin-Token": ADMIN_TOKEN})

    with request.urlopen(req) as resp:
        text = resp.read().decode("utf-8")
        data = json.loads(text)
        return data.get("Ballots", [])
    

def load_public_keys(path="public_keys.json"):
    with open(path, "r", encoding="utf-8") as f:
        db = json.load(f)
    return db

def get_json(url, headers = None):
    req = request.Request(url, headers = headers or {})
    with request.urlopen(req) as resp:
        return json.loads(resp.read().decode("utf-8"))
    
def get_plain_text(url):
    with request.urlopen(url) as resp:
        return resp.read().decode("utf-8")
    
def verify_ballot(ballot, pubKey_pem):
    voter = ballot["voter_id"]
    candy = ballot["candidate"]
    sign_hex = ballot["signature"]

    msg = f"{voter} -> {candy}".encode("utf-8")
    sign = bytes.fromhex(sign_hex)
    pubKey = serialization.load_pem_public_key(pubKey_pem.encode("utf-8"))

    try:
        pubKey.verify(sign, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False

def audit():
    #check voting status
    status = get_plain_text(f"{SERVER_URL}/status")
    if "open" in status.lower():
        print("Voting is still open! Wait for it to close.")
        return

    #get server results
    server_results = get_json(f"{SERVER_URL}/results")["results"]
    print("\nServer results report:", server_results)

    #get all ballots (admin)
    ballots_data = get_json(f"{SERVER_URL}/ballots", {"Admin-Token": ADMIN_TOKEN})
    ballots = ballots_data.get("Ballots", [])
    print(f"\nReceived {len(ballots)} ballots from server to check.")

    #load public keys
    pubKeys = load_public_keys()

    #recount votes
    count = {"Alice": 0, "Bob": 0, "Charlie": 0}
    checked = 0
    invalid = 0
    seen_voters = set()

    for i in ballots:
        voter = i.get("voter_id")
        candy = i.get("candidate")
        sign_hex = i.get("signature")

        #field checks
        if not voter or not candy or not sign_hex:
            invalid += 1
            continue
        if voter not in pubKeys:
            print(f"Bad ballot: {voter} not found in registrar.")
            invalid += 1
            continue
        if voter in seen_voters:
            print(f"Bad ballot: {voter} already voted.")
            invalid += 1
            continue
        if candy not in count:
            print(f"Bad ballot: unknown candidate {candy}.")
            invalid += 1
            continue

        #verify signature
        pub = serialization.load_pem_public_key(pubKeys[voter].encode("utf-8"))
        msg = f"{voter} -> {candy}".encode("utf-8")
        try:
            pub.verify(bytes.fromhex(sign_hex), msg, ec.ECDSA(hashes.SHA256()))
            count[candy] += 1
            seen_voters.add(voter)
            checked += 1
        except:
            print(f"Bad signature from {voter}")
            invalid += 1

    #compare reesults
    print("\nServer reported: ", server_results)
    print("Audit counted: ", count)

    if count == server_results:
        print("Results match!")
    else:
        print("Mismatch :(")

    print(f"\nChecked {checked} ballots. Found {invalid} invalid votes.")


def make_tally(ballots):
    counts = {}
    for i in ballots:
        candy = i.get("candidate")
        if not candy:
            continue
        counts[candy] = counts.get(candy, 0) + 1
    return counts

def prettify(counts):
    if not counts:
        print("No ballots available.")
        return
    
    total = sum(counts.values()) #total votes submitted
    print("\n>===- Final Vote Tally -===<")
    for candy, votes in counts.items():
        percent = (votes/total) * 100
        print(f"{candy}: {votes} votes -> ({percent:.1f}%)")
    print(">==========================<")
    print(f"Total votes: {total}\n")

def main():
    # election must be closed
    try:
        status = get_status().strip().lower()
    except Exception as e:
        print("Server /status could not be reached", e)
        return
    if "open" in status:
        print("Election is still open. Please wait for the elction to be closed before tallying votes.")
        return
    
    # fetch ballots (only admin)
    try:
        ballots = get_ballots()
    except error.HTTPError as e:
        print(f"HTTP {e.code} from /ballots: {e.read().decode('utf-8')}")
        return
    except Exception as e:
        print("Could not fetch /ballots: ", e)

    counts = make_tally(ballots)
    prettify(counts)

    audit()

if __name__ == "__main__":
    main()

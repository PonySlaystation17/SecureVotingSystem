# Test program for the remote voting system
    # Create voters
    # Starts server
    # Opens election
    # Casts random votes
    # Closes election
    # Shows results and runs the tallier
    # Stop the server

from registrar import gen_key_pair
from client import send_vote

import sys
import json
import random
import requests
import time
import subprocess

SERVER = "http://127.0.0.1:5000"
ADMIN_TOKEN = "very-very-secret-secret"

# Generate voters and keys pairs
def setup_voters():
    numVoters = 7
    voters = []
    db = {}
    for i in range (1, numVoters+1):
        voters.append(f"voter{i}")
    print("Generating keys for:", ", ".join(voters))
    for v in voters:
        db[v] = gen_key_pair(v)
    with open("public_keys.json", "w") as f:
        json.dump(db, f, indent=2)
    print("public_keys.json created.")
    return voters


# Start the server
def start_server():
    print("Starting server...")
    proc = subprocess.Popen([sys.executable, "server.py"])
    # pause for startup time
    time.sleep(2)
    print("Server should be running.\n")
    return proc

# Open and close election
def open_election():
    print("Opening election...")
    requests.post(f"{SERVER}/open", headers={"Admin-Token": ADMIN_TOKEN, "Content-Type": "application/json"}, json={})
    print("Election is open.\n")

def close_election():
    print("Closing election...")
    requests.post(f"{SERVER}/close", headers={"Admin-Token": ADMIN_TOKEN, "Content-Type": "application/json"}, json={})
    print("Election closed.\n")

# send votes
def cast_votes(voters):
    names = ["Alice", "Bob", "Charlie"]
    print("Casting votes...")
    for v in voters:
        choice = random.choice(names)
        print(f"{v} votes for {choice}")
        send_vote(v, choice)
    print("Votes sent.\n")

# View results
def show_results():
    print("\nServer results:")
    r = requests.get(f"{SERVER}/results")
    if r.status_code == 200:
        print(r.text)
    else:
        print("Server said:", r.text, "\n")

# tallier
def run_tallier():
    print("\nRunning tallier...")
    subprocess.run([sys.executable, "tallier.py"])

# stop server
def stop_server(proc):
    print("Stopping server. Test complete.")
    proc.terminate()


def main():
    voters = setup_voters()
    serve = start_server()

    try:
        open_election()
        cast_votes(voters)
        close_election()
        show_results()
        run_tallier()
    finally:
        stop_server(serve)

if __name__ == "__main__":
    main()

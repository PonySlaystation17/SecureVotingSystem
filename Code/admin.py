import sys, json
from urllib import request, error
import requests

# Define the server base URL
# Port 5000 on local host.
SERVER_URL = "http://127.0.0.1:5000"

#   Admin access token
ADMIN_TOKEN = "very-very-secret-secret"

#   Function that takes as input a path and sends an empty post request.
#   Create a Request object with method="POST", an empty JSON body, and Content-Type header
#   Open the URL and print the parsed JSON response
#   In the event of a HTTP Error, attempt to parse and print the JSON error body; otherwise display the HTTP code
#   In the event of other exceptions, your function should print a failure message.
def admin_post(path):
    url = f"{SERVER_URL}{path}"
    data = b"{}" #empty JSON
    req = request.Request(url, data = data, method = "POST", headers = {"Content-Type": "application/json", "Admin-Token": ADMIN_TOKEN})

    try:
        with request.urlopen(req) as resp:
            print(resp.read().decode("utf-8"))
    except error.HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode('utf-8')}")
    except Exception as e:
        print(f"Error: {e}")

#   Function that fetches the server status.
#   Ppens the /status endpoint and prints the parsed JSON response.
#   In the event of an exception, print a failure message.
def fetch_status():
    try:
        with request.urlopen(f"{SERVER_URL}/status") as resp:
            body = resp.read().decode("utf-8")
            print("Server replied: ", body)
    except Exception as e:
        print("Oops. Something went wrong: ", e)

#   Function to view ballots
def view_ballots():
    try:
        r = requests.get(f"{SERVER_URL}/ballots", headers = {"Admin-Token": ADMIN_TOKEN}, timeout = 5)
        print(r.status_code)
        print(r.text)
    except Exception as e:
        print("Server could not be reached", e)

#   Small helper function that tells users how to run the script.
def how_to():
    print("How to run: python admin.py open | close | status | ballots")

#   Parse command-line arguments and map them to actions.
#   Accepts the commands "open", "close", "status" and "ballots". 
def main():
    if len(sys.argv) != 2:
        how_to()
        return
    
    cmd = sys.argv[1].lower() 
    if cmd == "open":
        admin_post("/open")
    elif cmd == "close":
        admin_post("/close")
    elif cmd == "status":
        fetch_status()
    elif cmd == "ballots":
        view_ballots()
    else:
        how_to()

if __name__ == "__main__":
    main()

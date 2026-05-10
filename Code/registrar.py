from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization
import json
from pathlib import Path

#   Generate an ECDSA key pair for a given voter ID.
#   The private key is saved locally; the public key is returned for inclusion in the public database.
#   Generate a new ECDSA private key using the SECP256R1 curve
#   Serialize and save the private key to a PEM file (no encryption)
#   Serialize the public key to a PEM string (used by the server for signature verification)
def gen_key_pair(voterId):
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    private_pem = private_key.private_bytes(
        encoding = serialization.Encoding.PEM,
        format = serialization.PrivateFormat.PKCS8,
        encryption_algorithm= serialization.NoEncryption()
    )
    public_pem = public_key.public_bytes(
        encoding = serialization.Encoding.PEM,
        format = serialization.PublicFormat.SubjectPublicKeyInfo
    )

    priv_key_dir = Path("private_keys")
    priv_key_dir.mkdir(exist_ok = True)

    filename = priv_key_dir/f"private_{voterId}.pem"
    with open(filename, "wb") as f: #wb - write binary
        f.write(private_pem)

    return public_pem.decode("utf-8")


#   Prompt the user for number of voters and generates key pairs for each.        
#   Ask the user how many voters to register    
#   Load existing public key database if it exists, or start a new one
#   Generate key pairs for each voter and update the public key database
#   Save the updated public key database to disk
def main():
    voteNoText = input("How many voters are there please? ")
    voteNo = int(voteNoText)

    dbPath = Path("public_keys.json")
    if dbPath.exists():
        with dbPath.open("r", encoding = "utf-8") as f:
            pubDb = json.load(f)
    else:
        pubDb = {}

    print("Keys generated for:")
    for i in range(1, voteNo + 1):
        voterId = f"voter{i}"
        # pubPEMText = gen_key_pair(voterId)
        pubDb[voterId] = gen_key_pair(voterId) # = pubPEMText
        print(f"{voterId}")
    print(">-----------------<")
    
    with dbPath.open("w", encoding = "utf-8") as f:
        json.dump(pubDb, f, indent = 2)
    print(f"Updated {dbPath} with {voteNo} new voter(s).")

if __name__ == "__main__":
    main()
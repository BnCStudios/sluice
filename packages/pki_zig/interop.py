#!/usr/bin/env python3
"""Exchanges certificates, keys, requests and revocation lists between the Zig
PKI and the openssl command line.

    python3 interop.py zig-out/bin/pki-check

`zig build pki-check -- make DIRECTORY` puts the program there and writes the
first set of files into an existing directory.
"""
import subprocess
import sys
import tempfile
from pathlib import Path

HARNESS = str(Path(sys.argv[1]).resolve())


def run(*args, cwd, ok=True, says=""):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    output = result.stdout + result.stderr
    if (result.returncode == 0) != ok or says not in output:
        sys.exit(f"{' '.join(args)}\nexit {result.returncode}, wanted {'success' if ok else 'failure'} {says}\n{output}")


def zig_to_openssl(cwd):
    run(HARNESS, "make", ".", cwd=cwd)
    verify = ("openssl", "verify", "-x509_strict", "-CAfile", "root.pem", "-untrusted", "inter.pem", "-purpose", "sslserver")
    for kind in ("p256", "p384", "ed25519"):
        leaf = f"leaf-{kind}.pem"
        run(*verify, "-verify_hostname", "a.example.com", leaf, cwd=cwd)
        run(*verify, "-verify_ip", "10.0.0.1", leaf, cwd=cwd)
        run(*verify, "-verify_hostname", "b.example.com", leaf, cwd=cwd, ok=False)
        revoked = kind == "p384"
        run(*verify, "-crl_check", "-CRLfile", "crl.pem", leaf, cwd=cwd, ok=not revoked, says="revoked" if revoked else "OK")
        run("openssl", "req", "-in", f"req-{kind}.pem", "-verify", "-noout", cwd=cwd, says="verify OK")
        run("openssl", "x509", "-in", leaf, "-pubkey", "-noout", "-out", "a.pub", cwd=cwd)
        run("openssl", "pkey", "-in", f"key-{kind}.pem", "-pubout", "-out", "b.pub", cwd=cwd)
        if Path(cwd, "a.pub").read_text() != Path(cwd, "b.pub").read_text():
            sys.exit(f"key-{kind}.pem is not the key of {leaf}")
    return 3


CONFIG = """
[ca]
default_ca = own
[own]
database = index.txt
serial = serial
crlnumber = crlnumber
new_certs_dir = .
default_md = sha256
default_days = 1
default_crl_days = 1
policy = any
unique_subject = no
[any]
commonName = supplied
[req]
distinguished_name = dn
[dn]
[ca_ext]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[inter_ext]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
nameConstraints = critical,permitted;DNS:example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
[leaf_ext]
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:a.example.com
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"""


# Extensions as other tools write them, for both CAs and for the leaf, and the
# name to check, or none for a client. The `private` profile accepts all of them.
SERVER = "extendedKeyUsage = serverAuth\nsubjectAltName = DNS:a.example.com\n"
EASY_RSA = "basicConstraints = CA:FALSE\nsubjectKeyIdentifier = hash\nauthorityKeyIdentifier = keyid,issuer:always\n"
EASY_RSA_CA = (
    "basicConstraints = CA:TRUE\nsubjectKeyIdentifier = hash\n"
    "authorityKeyIdentifier = keyid:always,issuer:always\nkeyUsage = cRLSign, keyCertSign\n"
)
OTHERS = (
    # [v3_ca] in the openssl.cnf of OpenSSL 1.0.2.
    ("subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\nbasicConstraints = CA:true\n", SERVER, "a.example.com"),
    ("basicConstraints = CA:TRUE\n", SERVER, "a.example.com"),
    # x509-types/ca, server and client of easy-rsa 3.2.1.
    (EASY_RSA_CA, EASY_RSA + SERVER + "keyUsage = digitalSignature,keyEncipherment\n", "a.example.com"),
    (EASY_RSA_CA, EASY_RSA + "extendedKeyUsage = clientAuth\nkeyUsage = digitalSignature\n", None),
)


def openssl_to_zig(cwd, options, config=CONFIG, host="a.example.com"):
    for name, text in {"ca.cnf": config, "index.txt": "", "serial": "1000\n", "crlnumber": "01\n"}.items():
        Path(cwd, name).write_text(text)
    for name in ("root", "inter", "leaf"):
        run("openssl", "genpkey", *options, "-out", f"{name}.key", cwd=cwd)
        run("openssl", "req", "-new", "-config", "ca.cnf", "-key", f"{name}.key", "-subj", f"/CN={name}", "-out", f"{name}.req", cwd=cwd)

    def ca(*args):
        run("openssl", "ca", "-batch", "-config", "ca.cnf", "-notext", *args, cwd=cwd)

    # The digest comes with the key for Ed25519.
    digest = ("-md", "null") if "ED25519" in options else ()
    ca("-selfsign", "-keyfile", "root.key", "-extensions", "ca_ext", "-in", "root.req", "-out", "root.pem", *digest)
    issue = ("-cert", "root.pem", "-keyfile", "root.key", *digest)
    ca(*issue, "-extensions", "inter_ext", "-in", "inter.req", "-out", "inter.pem")
    issue = ("-cert", "inter.pem", "-keyfile", "inter.key", *digest)
    ca(*issue, "-extensions", "leaf_ext", "-in", "leaf.req", "-out", "leaf.pem")
    Path(cwd, "leaf.key").rename(Path(cwd, "key.pem"))
    Path(cwd, "leaf.req").rename(Path(cwd, "req.pem"))
    ca(*issue, "-gencrl", "-out", "crl.pem")
    check = ("check", ".", host) if host else ("check-client", ".")
    run(HARNESS, *check, cwd=cwd)
    says = "NameMismatch" if host else "WrongUsage"
    run(HARNESS, "check", ".", "b.example.com", cwd=cwd, ok=False, says=says)
    ca(*issue, "-revoke", "leaf.pem")
    ca(*issue, "-gencrl", "-out", "crl.pem")
    run(HARNESS, *check, cwd=cwd, ok=False, says="Revoked")


count = 0
with tempfile.TemporaryDirectory() as directory:
    count += zig_to_openssl(directory)
for options in (
    ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"),
    ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"),
    ("-algorithm", "ED25519"),
    ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"),
    ("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2049"),
):
    with tempfile.TemporaryDirectory() as directory:
        openssl_to_zig(directory, options)
        count += 1
for ca_ext, leaf_ext, host in OTHERS:
    config = f"{CONFIG[:CONFIG.index('[ca_ext]')]}[ca_ext]\n{ca_ext}[inter_ext]\n{ca_ext}[leaf_ext]\n{leaf_ext}"
    with tempfile.TemporaryDirectory() as directory:
        openssl_to_zig(directory, ("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"), config, host)
        count += 1
print(f"{count} chains, their keys, requests and revocation lists agree")

---
slug: fluss-tls-guide
title: "Securing Apache Fluss with TLS: Encryption, mTLS, and Certificate Rotation"
date: 2026-MM-DD
authors: [morazow]
tags: [guides]
description: "A step-by-step guide to TLS in Apache Fluss 1.1: encrypt client connections, authenticate clients and servers with certificates and rotate certificates without a restart."
image: ./assets/fluss_tls_guide/banner.png
---

Recently community approved a Fluss Improvement Proposal (FIP) to introduce Transport Layer Security (TLS) to encrypt the connections between Fluss clients and servers. We included this TLS support in Apache Fluss 1.1 release.

In this guide we are going to show how to build a secured cluster in six steps:

1. Encrypt the connections between clients and servers.
2. Send user names and passwords over the encrypted connection.
3. Authenticate clients with certificates instead of passwords (mutual TLS, mTLS).
4. Encrypt and authenticate the connections between the servers.
5. Replace certificates on a running cluster.
6. Monitor handshakes and certificate expiry.

Each step adds a few lines to the configuration of the previous one. We are going to setup local docker compose cluster to follow along, run each command and observe outputs of each step.

<!-- truncate -->

## What TLS covers in Fluss

A Fluss server accepts connections on named listeners. In this guide we are going to use two listeners:

- `CLIENT` for applications such as Flink job
- `INTERNAL` for the connections between the coordinator server and the tablet servers

```mermaid
flowchart LR
    client["Flink, Java client"]
    subgraph cluster["Fluss cluster"]
        coordinator["coordinator-server"]
        tablet["tablet-server"]
    end
    client -->|"CLIENT listener, port 9123"| coordinator
    client -->|"CLIENT listener, port 9123"| tablet
    coordinator <-->|"INTERNAL listener, port 9122"| tablet
```

You can configure TLS per each listener, with two configuration options:

- `security.ssl.enabled.listeners` lists the listeners that use TLS. All other listeners accept plaintext connections.
- `security.protocol.map` sets how each listener authenticates the side that connects to it.

The `security.protocol.map` has three built-in values: `PLAINTEXT` (no authentication, the default), `SASL`, and `mTLS` (new). Despite its name, `PLAINTEXT` only means that the server does not authenticate the connection. A listener listed in `security.ssl.enabled.listeners` is always encrypted.

For example, the `CLIENT` listener in this guide uses these setups:

| `security.ssl.enabled.listeners` | `security.protocol.map`       | Encrypted | Authentication         |
|----------------------------------|-------------------------------|-----------|------------------------|
| `CLIENT`                         | not set (default `PLAINTEXT`) | Yes       | None                   |
| `CLIENT`                         | `CLIENT:SASL`                 | Yes       | User name and password |
| `CLIENT`                         | `CLIENT:mTLS`                 | Yes       | Certificate            |

TLS is available in the Java client and in the Flink connector. The Rust, Python, and C++ clients do not have TLS options for the Fluss connection yet.

## Prerequisite

Before starting, you will need `docker` with `docker compose`, the Fluss 1.1 image, and the Fluss connector jar for Flink 1.20 version.

Let's create a working directory with this `docker-compose.yml` file:

```yaml title="docker-compose.yml"
services:
  zookeeper:
    image: zookeeper:3.9.2

  coordinator-server:
    image: apache/fluss:1.1.0
    command: coordinatorServer
    depends_on:
      - zookeeper
    volumes:
      - ./certs:/etc/fluss/certs:ro
      - remote-data:/tmp/fluss/remote-data

  tablet-server:
    image: apache/fluss:1.1.0
    command: tabletServer
    depends_on:
      - coordinator-server
    volumes:
      - ./certs:/etc/fluss/certs:ro
      - remote-data:/tmp/fluss/remote-data

  # A Flink cluster and the SQL client in one container, so the certificate files have the same
  # path for all three.
  flink:
    image: flink:1.20-scala_2.12-java11
    command: bash -c "/opt/flink/bin/start-cluster.sh && sleep infinity"
    volumes:
      - ./certs:/etc/fluss/certs:ro
      - ./fluss-flink-1.20-1.1.0.jar:/opt/flink/lib/fluss-flink-1.20.jar:ro

volumes:
  remote-data:
```

The docker compose file does not have any server configurations yet. In the following steps, we will create a second file for configuration options, and start the cluster with both files. For example:

```bash
docker compose down -v
docker compose -f docker-compose.yml -f step1-encrypt.yml up -d
```

The first command with `down -v` option removes the previous running cluster including its data so that each next step starts with an empty cluster.

## Certificates

To test the TLS support, the Fluss cluster needs things:

- A certificate authority (CA) that signs all certificates.
- One certificate for the servers.
- One certificate per client: `alice`, a regular user, and `admin`.
- A truststore with the CA certificate, so that each side can verify the other.

We are going to use the following script to create certificates in `./certs` with `openssl` and `keytool`:

```bash title="certs.sh"
#!/usr/bin/env bash
#   ./certs.sh          a CA, the server certificate, two client certificates
#   ./certs.sh server   a new server certificate from the same CA, to try certificate rotation
set -euo pipefail
mkdir -p "$(dirname "$0")/certs"
cd "$(dirname "$0")/certs"
PASS=changeit

# issue <name> <subject> <extensions>: a key, a certificate signed by the CA, and <name>.keystore.p12.
issue() {
    openssl req -newkey rsa:2048 -nodes -subj "$2" -keyout "$1.key" -out "$1.csr" 2> /dev/null
    openssl x509 -req -in "$1.csr" -CA ca.crt -CAkey ca.key -CAcreateserial -days 365 \
        -extfile <(printf '%s\n' "$3") -out "$1.crt" 2> /dev/null
    # Write the store under a temporary name and rename it, so that a server never reads half a file.
    openssl pkcs12 -export -name "$1" -in "$1.crt" -inkey "$1.key" -certfile ca.crt \
        -passout "pass:${PASS}" -out "$1.keystore.p12.tmp"
    chmod 644 "$1.keystore.p12.tmp"
    mv "$1.keystore.p12.tmp" "$1.keystore.p12"
    echo "$1: $(openssl x509 -in "$1.crt" -noout -subject -serial | tr '\n' ' ')"
}

issue_server() {
    # The names the servers advertise with both usages: a server also connects to other servers.
    issue server "/CN=fluss-server" \
        $'subjectAltName=DNS:coordinator-server,DNS:tablet-server\nextendedKeyUsage=serverAuth,clientAuth'
}

if [[ "${1:-}" == "server" ]]; then
    issue_server
    exit 0
fi

openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=fluss-demo-ca" \
    -keyout ca.key -out ca.crt 2> /dev/null
issue_server
issue alice "/O=Example/OU=Engineering/CN=alice" "extendedKeyUsage=clientAuth"
issue admin "/O=Example/CN=admin" "extendedKeyUsage=clientAuth"

# The truststore holds only the CA certificate. Servers and clients share it in this demo.
rm -f truststore.p12
keytool -importcert -noprompt -alias ca -file ca.crt -storetype PKCS12 -storepass "${PASS}" \
    -keystore truststore.p12 2> /dev/null
```

The Fluss docker image contains both tools, so you can also run the script in a container:

```bash
docker run --rm -v "$PWD":/work --entrypoint bash apache/fluss:1.1.0 /work/certs.sh
```

Expected output:

```
server: subject=CN = fluss-server serial=72CEA1797B8DC6A1D46D564EEF7646C308013496
alice: subject=O = Example, OU = Engineering, CN = alice serial=72CEA1797B8DC6A1D46D564EEF7646C308013497
admin: subject=O = Example, CN = admin serial=72CEA1797B8DC6A1D46D564EEF7646C308013498
```

<TBD>

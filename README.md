# Meshtastic MQTT Web

A self-hosted, radio-less web client for Meshtastic messaging over MQTT. Send and receive channel messages from a browser without attaching a LoRa radio to the web server.

## Features
- Docker Compose deployment on Linux
- Configurable MQTT broker, root topic and Meshtastic channel
- Native Meshtastic protobuf packets and conventional channel encryption
- Browser-based messaging, connection status and persistent SQLite history
- HTTP Basic authentication; MQTT credentials and channel key stay server-side

## Requirements
- Docker Engine with the Compose plugin
- Python 3 on the host for the node-ID generation command
- An accessible MQTT broker and a matching Meshtastic channel
- An MQTT-enabled radio gateway with matching uplink/downlink settings for RF delivery

## Installation
Clone this repository or download and extract its ZIP, then enter the project directory.

```bash
cp .env.example .env
chmod 600 .env
python3 -c 'import secrets; print("MESH_NODE_ID=!" + secrets.token_hex(4))'
nano .env
```

Copy the generated virtual node ID into the existing MESH_NODE_ID entry. Keep it stable across restarts. Do not reuse a physical radio's node ID.

| Setting | Description |
|---|---|
| WEB_BIND | Host IP to publish the web port; default 127.0.0.1 |
| WEB_PORT | Default 8091 |
| WEB_USER | Web login username |
| WEB_PASSWORD | Your own password, at least 12 characters |
| MQTT_HOST / MQTT_PORT | Broker hostname and port |
| MQTT_TLS | true for TLS with the broker's TLS port |
| MQTT_USER / MQTT_PASSWORD | Broker credentials, if required |
| MQTT_ROOT | Gateway root topic, e.g. msh/US |
| MESH_CHANNEL | Exact configured channel name |
| MESH_PSK | Existing channel PSK in standard Base64 |
| MESH_NODE_ID | Dedicated virtual node ID, e.g. !1234abcd |
| MESH_NODE_NAME | Local display name |

Use the existing channel key, not a newly generated one. Conventional 16- and 32-byte keys are supported; AQ== selects the well-known default key, AA== explicitly selects no encryption. Never commit your .env file.

```bash
docker compose up -d --build
docker compose ps
docker compose logs --tail=50
```

Open http://localhost:8091 on the host. For remote access, configure a trusted HTTPS reverse proxy (recommended) or bind to the host's LAN IP. Basic authentication over plain HTTP is not encrypted. Do not expose this port directly to the internet.

## Usage
Sign in with WEB_USER and WEB_PASSWORD. Check the MQTT connection indicator, leave the recipient blank for channel broadcasts, enter a message and click Send via MQTT. Test reception by sending from a configured radio on the same channel.

The MQTT topic is `<MQTT_ROOT>/2/e/<MESH_CHANNEL>/<gateway ID>`. Match your gateway configuration exactly. Publication confirms broker acceptance, not RF delivery. Public brokers may restrict traffic; a compatible MQTT downlink gateway is required for radio delivery. Optional addressed messages use the channel key, not PKI direct-message encryption; PKI packets are ignored. The app does not implement newer AEAD channel settings.

## Operations
```bash
docker compose logs -f
docker compose up -d --build
docker compose down
```
Messages persist in a named Docker volume. Do not use `docker compose down -v` unless intentionally deleting history.

## Troubleshooting
- Restarting: check logs and validate the web password, node ID and Base64 PSK.
- Connection refused: check container status, binding and port.
- 404: verify static/index.html exists inside the container.
- No MQTT traffic: verify broker credentials, topic, channel key and gateway settings.
- Check /api/state after signing in for connection status. Avoid sharing its token or private message history.

## Project status
Experimental independent implementation. The SQL placeholder bug discovered during initial deployment has been corrected. Full live broker and RF interoperability testing remains outstanding. No upstream third-party scripts are bundled.

## References
- [Meshtastic](https://meshtastic.org/)
- [MQTT configuration](https://meshtastic.org/docs/configuration/module/mqtt/)

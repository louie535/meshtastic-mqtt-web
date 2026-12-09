# Meshtastic MQTT Web — v0.2.0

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

The MQTT topic is `<MQTT_ROOT>/2/e/<MESH_CHANNEL>/<gateway ID>`. Match your gateway configuration exactly. Publication confirms broker acceptance, not RF delivery. Public brokers may restrict traffic; a compatible MQTT downlink gateway is required for radio delivery. Optional addressed messages in the original channel panel use the channel key, not PKI direct-message encryption. Use the separate Direct Messages panel for native PKI. The app does not implement newer AEAD channel settings.

## Manage up to five channels

The Channels panel lets authenticated users select, add, or remove up to five
MQTT mesh channels (including the initial channel). Enter the channel's exact
case-sensitive name and Base64 PSK. The key is used for that channel only. Each
channel has its own message view, and the app subscribes to its own native
Meshtastic MQTT topic. Channel management does not reconfigure any radios.

The initial `MESH_CHANNEL` and `MESH_PSK` are imported when upgrading or first
starting with an empty channel configuration. Existing channel history is
assigned to that initial channel. Afterward, the active list survives restarts
in SQLite; changing those environment values does not overwrite the saved list.
At least one channel must remain. Removing a channel stops its subscription,
removes its active key and preserves its stored messages; re-adding the same
name makes its history available again. The app announces its virtual identity
on active channels and uses the most recently discovered channel for legacy
routing acknowledgments when available.

Channel PSKs are stored server-side in the protected database, never returned
by the API or displayed afterward. Protect the database volume and backups
(including old backups of removed keys), and use HTTPS for the web interface.
These settings are local to the web app; your MQTT gateway and radios must be
configured separately for matching topics and keys.

## Native PKI Direct Messages

The web app remains entirely MQTT-only. It acts as its own virtual Meshtastic
node, using a dedicated X25519 identity, **never a physical radio's private
key**. The identity is generated on the server and persisted in the
owner-only `identity/` subdirectory alongside the SQLite database. No key is
sent to the browser except public identity metadata. The MQTT channel PSK is
used only for ordinary channel packets, including NodeInfo and legacy routing
ACKs. Private messages use the Meshtastic PKI wire format (X25519, SHA-256,
AES-256-CCM, eight-byte tag and four-byte nonce suffix), not a custom cipher.

Use a private broker with access controls and a compatible gateway with MQTT
uplink/downlink and encryption enabled. The gateway must know both nodes and
honor their MQTT forwarding settings; firmware, broker policies, radio topology,
and strict signature/ACK-proof configurations may prevent delivery. In particular,
newer firmware may suppress opaque encrypted RF uplinks. No direct radio link
to this application is used.

The app announces its public key through channel NodeInfo on reconnect, on
request, and approximately every ten minutes. Select a discovered node in
Direct Messages. Its public key must be present and unchanged. Discovery is
trust-on-first-use; the key availability badge is NOT proof of identity.
A different advertised public key blocks further sends to that node. Confirm
the peer's identity out of band. Do not use this experimental client for
sensitive communications without independent interoperability and security
review.

Use **Reset virtual identity** in the Direct Messages panel to rotate the
virtual key. Explicit confirmation is required. The node number, message history
and packet counter remain intact. Pending sends become failed; the new public key
is announced. Peers that pin the old key will need to forget/relearn the
virtual node. Old encrypted messages not yet decrypted cannot be recovered.
To change the virtual node number itself, stop the application, back up its data,
configure a new ID and use a fresh data volume (never reuse a physical node ID).
Do not share or commit the identity files.

DM text is stored in SQLite as plaintext, protected by the same web authentication
as channel history. Secure the disk, volume, and backups and use HTTPS for web
access. IDs, timing, routing and packet metadata remain visible to MQTT brokers.
A broker PUBACK is not mesh delivery. A matching legacy routing ACK marks
a message acknowledged but is not cryptographically verified or proof of reading;
routing errors are failed, and responses absent for 180 seconds become timeout.
Late matching routing responses may update a timed-out message. The present
implementation does not implement modern ACK proofs or XEdDSA signing.

### Testing and protocol review
Run `python -m unittest -v test_virtual_identity.py test_direct_messages.py test_channels.py`
on Linux after installing requirements. Tests use synthetic keys, mocked MQTT
and local SQLite. Physical radio/broker interoperability and newer firmware
signature/ACK-proof settings still require live testing before deployment.

References:
- [Firmware CryptoEngine](https://github.com/meshtastic/firmware/blob/develop/src/mesh/CryptoEngine.cpp)
- [Firmware MQTT](https://github.com/meshtastic/firmware/blob/develop/src/mqtt/MQTT.cpp)
- [Meshtastic encryption](https://meshtastic.org/docs/overview/encryption/)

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

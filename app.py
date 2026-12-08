import os, sqlite3, time, secrets, threading, base64, hmac, logging, functools, operator
from flask import Flask, request, jsonify, Response
from paho.mqtt import client as mqtt
from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from waitress import serve
from pathlib import Path
from contextlib import contextmanager
from virtual_identity import VirtualIdentity
from direct_messages import DirectMessages, parse_id

logging.basicConfig(level=logging.INFO)
def env(k, default=''):
    return os.getenv(k, default)
def node_id(s):
    return int(s[1:],16) if s.startswith('!') else int(s,0)
def hex_id(n):
    return f'!{n:08x}'
def key_bytes(s):
    if s == 'AQ==':
        return bytes.fromhex('d4f1bb3a20290759f0bcffabcf4e6901')
    if s == 'AA==':
        return b''
    key=base64.b64decode(s,validate=True)
    if len(key) not in (16,32):
        raise ValueError('PSK must be full base64 AES key, AQ== (default), or AA== (no encryption)')
    return key
NODE=node_id(env('MESH_NODE_ID'))
if not 0 < NODE < 0xffffffff: raise ValueError('Invalid node ID')
KEY=key_bytes(env('MESH_PSK'))
CHANNEL=env('MESH_CHANNEL')
ROOT=env('MQTT_ROOT','msh/US').strip('/')
if not CHANNEL or any(c in CHANNEL for c in '/+#'): raise ValueError('Invalid channel')
if not ROOT or any(c in ROOT for c in '+#'): raise ValueError('Invalid root')
CHANNEL_HASH=functools.reduce(operator.xor,CHANNEL.encode()+KEY,0)
TOPIC=f'{ROOT}/2/e/{CHANNEL}'
PKI_TOPIC=f'{ROOT}/2/e/PKI'
if CHANNEL=='PKI': raise ValueError('PKI is a reserved MQTT channel ID')
USER=env('WEB_USER','admin')
PASSWORD=env('WEB_PASSWORD')
if len(PASSWORD)<12 or PASSWORD=='CHANGE_ME': raise ValueError('Set a strong WEB_PASSWORD (12+ characters)')
DB=env('DB_PATH','/data/messages.db')
TOKEN=secrets.token_urlsafe(32)
app=Flask(__name__,static_folder='static')
app.config['MAX_CONTENT_LENGTH']=8192
connected=threading.Event()
@contextmanager
def db():
    c=sqlite3.connect(DB,timeout=10)
    c.row_factory=sqlite3.Row
    try:
        with c: yield c
    finally:
        c.close()
with db() as c:
    c.executescript('CREATE TABLE IF NOT EXISTS messages (seq INTEGER PRIMARY KEY, sender INTEGER, packet INTEGER, recipient INTEGER, body TEXT, ts INTEGER, direction TEXT, UNIQUE(sender,packet)); CREATE TABLE IF NOT EXISTS nodes (id INTEGER PRIMARY KEY, name TEXT);')
def save(sender, packet, recipient, body, direction):
    with db() as c:
        c.execute('INSERT OR IGNORE INTO messages(sender,packet,recipient,body,ts,direction) VALUES (?,?,?,?,?,?)',(sender,packet,recipient,body,int(time.time()),direction))
def crypt(payload,sender,packet):
    if not KEY: return payload
    nonce=packet.to_bytes(8,'little')+sender.to_bytes(4,'little')+bytes(4)
    ctx=Cipher(algorithms.AES(KEY),modes.CTR(nonce)).encryptor()
    return ctx.update(payload)+ctx.finalize()
def publish_packet(packet,channel,wait=False):
    e=mqtt_pb2.ServiceEnvelope(packet=packet,channel_id=channel,gateway_id=hex_id(NODE))
    result=client.publish(f'{ROOT}/2/e/{channel}/{hex_id(NODE)}',e.SerializeToString(),qos=1,retain=False)
    if wait:
        result.wait_for_publish(timeout=5)
        if not result.is_published(): raise RuntimeError()
    return result

def channel_send(data,dest,packet,ack=False,wait=False):
    p=mesh_pb2.MeshPacket(to=dest,id=packet,channel=CHANNEL_HASH,hop_limit=3,hop_start=3,want_ack=ack,rx_time=int(time.time()))
    setattr(p,'from',NODE)
    if KEY: p.encrypted=crypt(data.SerializeToString(),NODE,packet)
    else: p.decoded.CopyFrom(data)
    return publish_packet(p,CHANNEL,wait)

identity=VirtualIdentity(Path(DB).parent/'identity',NODE,env('MESH_NODE_NAME','Mesh Web'),env('MESH_NODE_SHORT_NAME','WEB'))
dm=DirectMessages(db,identity,publish_packet,channel_send)

def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code==0:
        client.subscribe(TOPIC+'/#',qos=1)
        client.subscribe(PKI_TOPIC+'/#',qos=1)
        connected.set()
        try: dm.announce(force=True)
        except Exception: logging.warning('Node discovery announcement failed')
    else: connected.clear()
def on_disconnect(*args):
    connected.clear()
def on_message(client,userdata,msg):
    try:
        if len(msg.payload)>4096: return
        e=mqtt_pb2.ServiceEnvelope.FromString(msg.payload)
        if not e.HasField('packet'): return
        p=e.packet
        sender=getattr(p,'from')
        if sender==NODE or not 0<sender<0xffffffff or p.to not in (NODE,0xffffffff): return
        if e.channel_id=='PKI':
            if msg.topic.startswith(PKI_TOPIC+'/'): dm.receive(p)
            return
        if e.channel_id!=CHANNEL or not msg.topic.startswith(TOPIC+'/') or p.pki_encrypted: return
        if p.HasField('decoded'): d=p.decoded
        elif p.HasField('encrypted'): d=mesh_pb2.Data.FromString(crypt(p.encrypted,sender,p.id))
        else: return
        if d.portnum==portnums_pb2.TEXT_MESSAGE_APP:
            save(sender,p.id,p.to,d.payload.decode('utf-8'),'received')
        elif d.portnum==portnums_pb2.NODEINFO_APP:
            u=mesh_pb2.User.FromString(d.payload)
            with db() as c: c.execute('INSERT OR REPLACE INTO nodes VALUES (?,?)',(sender,(u.long_name or u.short_name)[:80]))
            dm.contact(sender,u)
            dm.respond_to_nodeinfo(sender,d)
        elif d.portnum==portnums_pb2.ROUTING_APP:
            dm.routing(p,d)
    except Exception:
        logging.debug('Ignored undecodable packet')
client=mqtt.Client(mqtt.CallbackAPIVersion.VERSION2,client_id='meshweb-'+hex_id(NODE)[1:]+'-'+secrets.token_hex(4))
client.on_connect=on_connect
client.on_disconnect=on_disconnect
client.on_message=on_message
if env('MQTT_USER'): client.username_pw_set(env('MQTT_USER'),env('MQTT_PASSWORD'))
if env('MQTT_TLS').lower()=='true': client.tls_set()
client.reconnect_delay_set(1,60)
@app.before_request
def auth():
    a=request.authorization
    if not a or not hmac.compare_digest(a.username or '',USER) or not hmac.compare_digest(a.password or '',PASSWORD):
        return Response('Authentication required',401,{'WWW-Authenticate':'Basic realm="Meshtastic MQTT"'})
@app.after_request
def headers(r):
    r.headers['Cache-Control']='no-store'
    r.headers['X-Content-Type-Options']='nosniff'
    r.headers['X-Frame-Options']='DENY'
    return r
@app.get('/')
def home(): return app.send_static_file('index.html')
@app.get('/api/state')
def state():
    with db() as c:
        rows=c.execute('SELECT m.*, COALESCE(n.name, "") AS name FROM messages m LEFT JOIN nodes n ON m.sender=n.id ORDER BY seq DESC LIMIT 300').fetchall()
    return jsonify(connected=connected.is_set(),channel=CHANNEL,node=hex_id(NODE),name=env('MESH_NODE_NAME','Mesh Web'),token=TOKEN,messages=[dict(r) for r in reversed(rows)])
@app.get('/api/history')
def history():
    before=request.args.get('before',type=int)
    with db() as c:
        rows=c.execute('SELECT m.*, COALESCE(n.name, "") AS name FROM messages m LEFT JOIN nodes n ON m.sender=n.id WHERE (? IS NULL OR seq < ?) ORDER BY seq DESC LIMIT 100',(before,before)).fetchall()
    return jsonify(messages=[dict(r) for r in reversed(rows)])

@app.post('/api/send')
def send():
    if not hmac.compare_digest(request.headers.get('X-Mesh-Token',''),TOKEN): return jsonify(error='Invalid request token'),403
    if not connected.is_set(): return jsonify(error='MQTT disconnected'),503
    data=request.get_json(silent=True)
    if not isinstance(data,dict): return jsonify(error='Invalid request'),400
    body=data.get('text','')
    if not isinstance(body,str) or not body.strip() or len(body.encode())>200: return jsonify(error='Message must contain 1–200 UTF-8 bytes'),400
    try:
        dest=node_id(data['to']) if data.get('to') else 0xffffffff
        if not 0<dest<=0xffffffff: raise ValueError()
    except (ValueError,TypeError): return jsonify(error='Invalid recipient ID'),400
    packet=identity.next_packet_id()
    d=mesh_pb2.Data(portnum=portnums_pb2.TEXT_MESSAGE_APP,payload=body.encode())
    try: channel_send(d,dest,packet,False,True)
    except Exception: return jsonify(error='Broker acknowledgment not received; delivery unknown'),503
    save(NODE,packet,dest,body,'published')
    return jsonify(ok=True)
@app.get('/api/dm/contacts')
def dm_contacts():
    with dm.lock:
        return jsonify(enabled=True,connected=connected.is_set(),node=hex_id(NODE),identity=identity.public_metadata(),contacts=dm.contacts())

@app.get('/api/dm/<remote>/history')
def dm_history(remote):
    try: dest=parse_id(remote)
    except ValueError as e: return jsonify(error=str(e)),400
    return jsonify(messages=dm.history(dest,request.args.get('before',type=int)))

@app.post('/api/dm/<remote>/read')
def dm_read(remote):
    if not hmac.compare_digest(request.headers.get('X-Mesh-Token',''),TOKEN): return jsonify(error='Invalid request token'),403
    try:
        dest=parse_id(remote)
        data=request.get_json(silent=True)
        through=data.get('through') if isinstance(data,dict) else None
        if type(through) is not int or not 0<through<2**63: raise ValueError('Invalid message sequence')
    except ValueError as e: return jsonify(error=str(e)),400
    dm.mark_read(dest,through)
    return jsonify(ok=True)

@app.post('/api/dm/<remote>/send')
def dm_send(remote):
    if not hmac.compare_digest(request.headers.get('X-Mesh-Token',''),TOKEN): return jsonify(error='Invalid request token'),403
    if not connected.is_set(): return jsonify(error='MQTT disconnected'),503
    data=request.get_json(silent=True)
    try:
        dest=parse_id(remote)
        if not isinstance(data,dict): raise ValueError('Invalid request')
        packet=dm.send(dest,data.get('text'))
    except ValueError as e: return jsonify(error=str(e)),400
    return jsonify(ok=True,packet=packet)

@app.post('/api/dm/identity/reset')
def dm_reset():
    if not hmac.compare_digest(request.headers.get('X-Mesh-Token',''),TOKEN): return jsonify(error='Invalid request token'),403
    data=request.get_json(silent=True)
    if not isinstance(data,dict) or data.get('confirm')!='RESET': return jsonify(error='Explicit RESET confirmation required'),400
    try:
        with dm.lock:
            dm.reset()
            return jsonify(ok=True,identity=identity.public_metadata())
    except OSError: return jsonify(error='Identity reset failed; check persistent storage'),503

def discovery_loop():
    while True:
        time.sleep(60)
        if connected.is_set():
            try: dm.announce()
            except Exception: logging.warning('Node discovery announcement failed')

if __name__=='__main__':
    client.connect_async(env('MQTT_HOST'),int(env('MQTT_PORT','1883')),keepalive=60)
    client.loop_start()
    threading.Thread(target=discovery_loop,daemon=True).start()
    serve(app,host='0.0.0.0',port=8080)

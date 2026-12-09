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
channel_lock=threading.RLock()
MAX_CHANNELS=5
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
    if os.name=='posix': os.chmod(DB,0o600)
    columns={row['name'] for row in c.execute('PRAGMA table_info(messages)')}
    if 'channel' not in columns:
        c.execute('ALTER TABLE messages ADD COLUMN channel TEXT')
    c.execute('UPDATE messages SET channel=? WHERE channel IS NULL',(CHANNEL,))
    c.execute('CREATE INDEX IF NOT EXISTS messages_by_channel ON messages(channel,seq)')
    c.execute('CREATE TABLE IF NOT EXISTS mesh_channels (position INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, psk BLOB NOT NULL)')
    c.execute('CREATE TABLE IF NOT EXISTS node_channels (node INTEGER NOT NULL, channel TEXT NOT NULL, seen INTEGER NOT NULL, PRIMARY KEY(node,channel))')
    if not c.execute('SELECT 1 FROM mesh_channels LIMIT 1').fetchone():
        c.execute('INSERT INTO mesh_channels(name,psk) VALUES (?,?)',(CHANNEL,KEY))

def channel_names():
    with db() as c:
        return [r['name'] for r in c.execute('SELECT name FROM mesh_channels ORDER BY position')]

def channel_key(name):
    with db() as c:
        row=c.execute('SELECT psk FROM mesh_channels WHERE name=?',(name,)).fetchone()
    if row is None: raise ValueError('Unknown channel')
    return bytes(row['psk'])

def primary_channel():
    return channel_names()[0]

def selected_channel(value=None):
    if value is None or value=='': return primary_channel()
    if not isinstance(value,str) or value not in channel_names(): raise ValueError('Unknown channel')
    return value

def valid_channel_name(value):
    if not isinstance(value,str) or not value or value!=value.strip():
        raise ValueError('Enter a valid channel name')
    try: length=len(value.encode('utf-8'))
    except UnicodeError: raise ValueError('Invalid channel name') from None
    if length>64 or value.lower()=='pki' or any(ch in '/+#' or ord(ch)<32 or ord(ch)==127 for ch in value):
        raise ValueError('Invalid or reserved channel name')
    return value

def remember_channel(node,channel):
    with db() as c:
        c.execute('INSERT INTO node_channels VALUES (?,?,?) ON CONFLICT(node,channel) DO UPDATE SET seen=excluded.seen',(node,channel,int(time.time())))

def peer_channel(node):
    with db() as c:
        row=c.execute('SELECT nc.channel FROM node_channels nc JOIN mesh_channels mc ON mc.name=nc.channel WHERE nc.node=? ORDER BY nc.seen DESC,mc.position LIMIT 1',(node,)).fetchone()
    return row['channel'] if row else primary_channel()

def save(sender, packet, recipient, body, direction, channel=None):
    with db() as c:
        c.execute('INSERT OR IGNORE INTO messages(sender,packet,recipient,body,ts,direction,channel) VALUES (?,?,?,?,?,?,?)',(sender,packet,recipient,body,int(time.time()),direction,channel or primary_channel()))
def crypt(payload,sender,packet,key=None):
    key=KEY if key is None else key
    if not key: return payload
    nonce=packet.to_bytes(8,'little')+sender.to_bytes(4,'little')+bytes(4)
    ctx=Cipher(algorithms.AES(key),modes.CTR(nonce)).encryptor()
    return ctx.update(payload)+ctx.finalize()
def publish_packet(packet,channel,wait=False):
    e=mqtt_pb2.ServiceEnvelope(packet=packet,channel_id=channel,gateway_id=hex_id(NODE))
    result=client.publish(f'{ROOT}/2/e/{channel}/{hex_id(NODE)}',e.SerializeToString(),qos=1,retain=False)
    if wait:
        result.wait_for_publish(timeout=5)
        if not result.is_published(): raise RuntimeError()
    return result

def channel_send(data,dest,packet,ack=False,wait=False,channel=None):
    with channel_lock:
        channel=channel or peer_channel(dest)
        key=channel_key(channel)
        channel_hash=functools.reduce(operator.xor,channel.encode()+key,0)
        p=mesh_pb2.MeshPacket(to=dest,id=packet,channel=channel_hash,hop_limit=3,hop_start=3,want_ack=ack,rx_time=int(time.time()))
        setattr(p,'from',NODE)
        if key: p.encrypted=crypt(data.SerializeToString(),NODE,packet,key)
        else: p.decoded.CopyFrom(data)
        result=publish_packet(p,channel,False)
    if wait:
        result.wait_for_publish(timeout=5)
        if not result.is_published(): raise RuntimeError()
    return result

def dm_channel_send(data,dest,packet,ack=False,wait=False):
    if dest!=0xffffffff or data.portnum!=portnums_pb2.NODEINFO_APP:
        return channel_send(data,dest,packet,ack,wait)
    # Different IDs for separate channel transmissions, even when PSKs coincide.
    result=None
    for index,name in enumerate(channel_names()):
        try:
            result=channel_send(data,dest,packet if index==0 else identity.next_packet_id(),ack,wait,name)
        except ValueError:
            continue
    return result

identity=VirtualIdentity(Path(DB).parent/'identity',NODE,env('MESH_NODE_NAME','Mesh Web'),env('MESH_NODE_SHORT_NAME','WEB'))
dm=DirectMessages(db,identity,publish_packet,dm_channel_send)

def on_connect(client, userdata, flags, reason_code, properties):
    if reason_code==0:
        with channel_lock:
            for name in channel_names(): client.subscribe(f'{ROOT}/2/e/{name}/#',qos=1)
            client.subscribe(PKI_TOPIC+'/#',qos=1)
            connected.set()
        try: dm.announce(force=True)
        except Exception: logging.warning('Node discovery announcement failed')
    else: connected.clear()
def on_disconnect(*args):
    with channel_lock: connected.clear()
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
        channel=e.channel_id
        if p.pki_encrypted or not msg.topic.startswith(f'{ROOT}/2/e/{channel}/'): return
        with channel_lock:
            key=channel_key(channel)
        if p.HasField('decoded'): d=p.decoded
        elif p.HasField('encrypted'): d=mesh_pb2.Data.FromString(crypt(p.encrypted,sender,p.id,key))
        else: return
        if d.portnum==portnums_pb2.TEXT_MESSAGE_APP:
            save(sender,p.id,p.to,d.payload.decode('utf-8'),'received',channel)
        elif d.portnum==portnums_pb2.NODEINFO_APP:
            u=mesh_pb2.User.FromString(d.payload)
            with db() as c: c.execute('INSERT OR REPLACE INTO nodes VALUES (?,?)',(sender,(u.long_name or u.short_name)[:80]))
            remember_channel(sender,channel)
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
    names=channel_names()
    requested=request.args.get('channel')
    channel=requested if requested in names else names[0]
    with db() as c:
        rows=c.execute('SELECT m.*, COALESCE(n.name, "") AS name FROM messages m LEFT JOIN nodes n ON m.sender=n.id WHERE m.channel=? ORDER BY seq DESC LIMIT 300',(channel,)).fetchall()
    return jsonify(connected=connected.is_set(),channel=channel,channels=names,node=hex_id(NODE),name=env('MESH_NODE_NAME','Mesh Web'),token=TOKEN,messages=[dict(r) for r in reversed(rows)])
@app.get('/api/history')
def history():
    before=request.args.get('before',type=int)
    try: channel=selected_channel(request.args.get('channel'))
    except ValueError as e: return jsonify(error=str(e)),400
    with db() as c:
        rows=c.execute('SELECT m.*, COALESCE(n.name, "") AS name FROM messages m LEFT JOIN nodes n ON m.sender=n.id WHERE m.channel=? AND (? IS NULL OR seq < ?) ORDER BY seq DESC LIMIT 100',(channel,before,before)).fetchall()
    return jsonify(messages=[dict(r) for r in reversed(rows)])

@app.post('/api/send')
def send():
    if not hmac.compare_digest(request.headers.get('X-Mesh-Token',''),TOKEN): return jsonify(error='Invalid request token'),403
    if not connected.is_set(): return jsonify(error='MQTT disconnected'),503
    data=request.get_json(silent=True)
    if not isinstance(data,dict): return jsonify(error='Invalid request'),400
    body=data.get('text','')
    try:
        if not isinstance(body,str) or not body.strip() or len(body.encode())>200: raise ValueError()
    except (ValueError,UnicodeError): return jsonify(error='Message must contain 1–200 UTF-8 bytes'),400
    try:
        dest=node_id(data['to']) if data.get('to') else 0xffffffff
        if not 0<dest<=0xffffffff: raise ValueError()
    except (ValueError,TypeError): return jsonify(error='Invalid recipient ID'),400
    try: channel=selected_channel(data.get('channel'))
    except ValueError as e: return jsonify(error=str(e)),400
    packet=identity.next_packet_id()
    d=mesh_pb2.Data(portnum=portnums_pb2.TEXT_MESSAGE_APP,payload=body.encode())
    try: channel_send(d,dest,packet,False,True,channel)
    except Exception: return jsonify(error='Broker acknowledgment not received; delivery unknown'),503
    save(NODE,packet,dest,body,'published',channel)
    return jsonify(ok=True)
@app.get('/api/channels')
def channel_list():
    return jsonify(channels=channel_names(),limit=MAX_CHANNELS)

@app.post('/api/channels')
def channel_add():
    if not hmac.compare_digest(request.headers.get('X-Mesh-Token',''),TOKEN): return jsonify(error='Invalid request token'),403
    data=request.get_json(silent=True)
    try:
        if not isinstance(data,dict): raise ValueError('Invalid request')
        name=valid_channel_name(data.get('name'))
        psk=data.get('psk')
        if not isinstance(psk,str) or not psk or len(psk)>64: raise ValueError('Enter a valid Base64 PSK')
        try: key=key_bytes(psk)
        except (ValueError,UnicodeError): raise ValueError('Enter a valid Base64 PSK') from None
        with channel_lock:
            with db() as c:
                if c.execute('SELECT 1 FROM mesh_channels WHERE name=?',(name,)).fetchone(): raise ValueError('Channel already exists')
                if c.execute('SELECT count(*) FROM mesh_channels').fetchone()[0]>=MAX_CHANNELS: raise ValueError('Maximum five channels')
                c.execute('INSERT INTO mesh_channels(name,psk) VALUES (?,?)',(name,key))
            if connected.is_set():
                client.subscribe(f'{ROOT}/2/e/{name}/#',qos=1)
        if connected.is_set():
            try: dm.announce(force=True)
            except Exception: logging.warning('Node discovery announcement failed')
        return jsonify(ok=True,channels=channel_names()),201
    except ValueError as e: return jsonify(error=str(e)),400

@app.delete('/api/channels')
def channel_remove():
    if not hmac.compare_digest(request.headers.get('X-Mesh-Token',''),TOKEN): return jsonify(error='Invalid request token'),403
    data=request.get_json(silent=True)
    try:
        if not isinstance(data,dict): raise ValueError('Invalid request')
        name=valid_channel_name(data.get('name'))
        with channel_lock:
            with db() as c:
                if not c.execute('SELECT 1 FROM mesh_channels WHERE name=?',(name,)).fetchone(): raise ValueError('Unknown channel')
                if c.execute('SELECT count(*) FROM mesh_channels').fetchone()[0]<=1: raise ValueError('Keep at least one channel')
                c.execute('PRAGMA secure_delete=ON')
                c.execute('DELETE FROM mesh_channels WHERE name=?',(name,))
                c.execute('DELETE FROM node_channels WHERE channel=?',(name,))
            if connected.is_set(): client.unsubscribe(f'{ROOT}/2/e/{name}/#')
        return jsonify(ok=True,channels=channel_names())
    except ValueError as e: return jsonify(error=str(e)),400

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

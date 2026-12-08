"""Native Meshtastic PKI wire format over MQTT, independent implementation."""
import hashlib
import secrets
import struct
import threading
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from meshtastic.protobuf import mesh_pb2, portnums_pb2

BROADCAST=0xffffffff
ACK_TIMEOUT=180
PKI_OVERHEAD=12

def parse_id(value):
    if not isinstance(value,str) or len(value)!=9 or value[0]!='!' or any(c not in '0123456789abcdefABCDEF' for c in value[1:]):
        raise ValueError('Invalid node ID')
    n=int(value[1:],16)
    if not 0<n<BROADCAST: raise ValueError('Invalid node ID')
    return n

def text_bytes(value):
    if not isinstance(value,str) or not value.strip():
        raise ValueError('Message must contain 1–200 UTF-8 bytes')
    try: data=value.encode('utf-8')
    except UnicodeError: raise ValueError('Invalid message text') from None
    if len(data)>200: raise ValueError('Message must contain 1–200 UTF-8 bytes')
    return data

def clip_utf8(value,limit):
    return value.encode('utf-8')[:limit].decode('utf-8','ignore')

def nonce(sender,packet_id,extra):
    if len(extra)!=4: raise ValueError('Invalid nonce suffix')
    return struct.pack('<I',packet_id)+extra+struct.pack('<I',sender)+b'\0'

def seal(identity,peer_key,sender,packet_id,data,extra=None):
    extra=secrets.token_bytes(4) if extra is None else extra
    key=hashlib.sha256(identity.exchange(peer_key)).digest()
    return AESCCM(key,tag_length=8).encrypt(nonce(sender,packet_id,extra),data,None)+extra

def open_packet(identity,peer_key,sender,packet_id,wire):
    if len(wire)<=PKI_OVERHEAD: raise ValueError('Invalid PKI envelope length')
    key=hashlib.sha256(identity.exchange(peer_key)).digest()
    return AESCCM(key,tag_length=8).decrypt(nonce(sender,packet_id,wire[-4:]),wire[:-4],None)

class DirectMessages:
    def __init__(self,db,identity,publish,channel_send):
        self.db,self.identity,self.publish,self.channel_send=db,identity,publish,channel_send
        self.local=identity.node_number
        self.lock=threading.RLock()
        self.last_announce=float('-inf')
        self.responses={}
        with db() as c:
            c.executescript("""
                CREATE TABLE IF NOT EXISTS dm_contacts (
                    remote INTEGER PRIMARY KEY, long_name TEXT NOT NULL,
                    short_name TEXT NOT NULL, public_key BLOB,
                    conflict INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE IF NOT EXISTS dm_messages (
                    seq INTEGER PRIMARY KEY,remote INTEGER NOT NULL,direction TEXT NOT NULL,
                    packet INTEGER NOT NULL,body TEXT NOT NULL,ts INTEGER NOT NULL,
                    is_read INTEGER NOT NULL,status TEXT NOT NULL,reason TEXT NOT NULL DEFAULT '',
                    UNIQUE(remote,direction,packet));
                CREATE INDEX IF NOT EXISTS dm_conversation ON dm_messages(remote,seq);
            """)
            c.execute("INSERT OR IGNORE INTO dm_contacts(remote,long_name,short_name) SELECT id,COALESCE(name,''),'' FROM nodes WHERE id>0 AND id<? AND id!=?",(BROADCAST,self.local))

    def contact(self,sender,user):
        if not 0<sender<BROADCAST or sender==self.local: return
        # Require the advertised node identifier to match the packet sender.
        if user.id and user.id.lower()!=f'!{sender:08x}': return
        key=bytes(user.public_key)
        if len(key)==32:
            try: self.identity.exchange(key)
            except ValueError: key=None
        else: key=None
        with self.lock,self.db() as c:
            old=c.execute('SELECT public_key,conflict FROM dm_contacts WHERE remote=?',(sender,)).fetchone()
            if old and old['public_key'] and key and old['public_key']!=key:
                c.execute('UPDATE dm_contacts SET conflict=1 WHERE remote=?',(sender,))
                return
            c.execute("""INSERT INTO dm_contacts(remote,long_name,short_name,public_key)
                VALUES (?,?,?,?) ON CONFLICT(remote) DO UPDATE SET
                long_name=excluded.long_name,short_name=excluded.short_name,
                public_key=COALESCE(dm_contacts.public_key,excluded.public_key)""",
                (sender,user.long_name[:80],user.short_name[:20],key))

    def peer_key(self,remote):
        with self.db() as c:
            row=c.execute('SELECT public_key,conflict FROM dm_contacts WHERE remote=?',(remote,)).fetchone()
        if not row or row['conflict'] or not row['public_key']: return None
        return bytes(row['public_key'])

    def expire(self,c):
        c.execute("UPDATE dm_messages SET status='timeout',reason='No matching routing ACK' WHERE status='pending' AND ts<=?",(int(time.time())-ACK_TIMEOUT,))

    def contacts(self):
        with self.lock,self.db() as c:
            self.expire(c)
            rows=c.execute("""SELECT n.remote,n.long_name,n.short_name,n.conflict,
                n.public_key IS NOT NULL AS has_key,
                (SELECT count(*) FROM dm_messages m WHERE m.remote=n.remote AND m.is_read=0) AS unread
                FROM dm_contacts n ORDER BY long_name,remote""").fetchall()
        return [dict(r,available=bool(r['has_key'] and not r['conflict'])) for r in rows]

    def history(self,remote,before=None):
        with self.db() as c:
            self.expire(c)
            rows=c.execute("""SELECT * FROM dm_messages WHERE remote=? AND (? IS NULL OR seq<?)
                             ORDER BY seq DESC LIMIT 100""",(remote,before,before)).fetchall()
        return [dict(r) for r in reversed(rows)]

    def mark_read(self,remote,through):
        with self.db() as c:
            c.execute("UPDATE dm_messages SET is_read=1 WHERE remote=? AND seq<=? AND direction='received'",(remote,through))

    def finish(self,remote,packet,status,reason):
        with self.db() as c:
            c.execute("""UPDATE dm_messages SET status=?,reason=? WHERE remote=? AND packet=?
                        AND direction='sent' AND status IN ('pending','timeout')""",
                        (status,reason,remote,packet))

    def announce(self,force=False,to=BROADCAST,want_response=True):
        with self.lock:
            now=time.monotonic()
            if not force and now-self.last_announce<600: return
            user=mesh_pb2.User(id=self.identity.hex_id,long_name=clip_utf8(self.identity.long_name,39),
                               short_name=clip_utf8(self.identity.short_name,4),public_key=self.identity.public_key)
            data=mesh_pb2.Data(portnum=portnums_pb2.NODEINFO_APP,payload=user.SerializeToString(),want_response=want_response,bitfield=1 | (2 if want_response else 0))
            result=self.channel_send(data,to,self.identity.next_packet_id(),False,False)
            if getattr(result,'rc',0)==0 and to==BROADCAST: self.last_announce=now

    def respond_to_nodeinfo(self,sender,packet):
        if not packet.want_response: return
        with self.lock:
            now=time.monotonic()
            if self.responses.get(sender,float('-inf'))+60>now: return
            # Limit responder state and rate, including untrusted NodeInfo.
            if len(self.responses)>1000: self.responses.clear()
            self.responses[sender]=now
            self.announce(force=True,to=sender,want_response=False)

    def send(self,remote,body):
        payload=text_bytes(body)
        if not 0<remote<BROADCAST or remote==self.local: raise ValueError('Invalid destination')
        with self.lock:
            key=self.peer_key(remote)
            if key is None: raise ValueError('Recipient public key unavailable or changed')
            packet_id=self.identity.next_packet_id()
            data=mesh_pb2.Data(portnum=portnums_pb2.TEXT_MESSAGE_APP,payload=payload,bitfield=1)
            p=mesh_pb2.MeshPacket(to=remote,id=packet_id,channel=0,hop_limit=3,hop_start=3,want_ack=True,pki_encrypted=True)
            setattr(p,'from',self.local)
            p.encrypted=seal(self.identity,key,self.local,packet_id,data.SerializeToString())
            with self.db() as c:
                c.execute("""INSERT INTO dm_messages(remote,direction,packet,body,ts,is_read,status)
                    VALUES (?,'sent',?,?,?,1,'pending')""",(remote,packet_id,body,int(time.time())))
            try:
                result=self.publish(p,'PKI',False)
            except Exception:
                result=None
        try:
            if result is None: raise ConnectionError()
            result.wait_for_publish(timeout=5)
            if not result.is_published(): raise ConnectionError()
        except Exception:
            self.finish(remote,packet_id,'failed','Broker publication not confirmed; delivery unknown')
        return packet_id

    def receive(self,p):
        sender=getattr(p,'from')
        if p.to!=self.local or not 0<sender<BROADCAST or sender==self.local or not p.id or p.channel!=0 or not p.HasField('encrypted'):
            return
        with self.lock:
            key=self.peer_key(sender)
            if key is None: return
            try:
                d=mesh_pb2.Data.FromString(open_packet(self.identity,key,sender,p.id,p.encrypted))
                if d.portnum!=portnums_pb2.TEXT_MESSAGE_APP: return
                body=d.payload.decode('utf-8')
            except (InvalidTag,ValueError,UnicodeError):
                return
            with self.db() as c:
                c.execute("""INSERT OR IGNORE INTO dm_messages(remote,direction,packet,body,ts,is_read,status)
                    VALUES (?,'received',?,?,?,0,'received')""",(sender,p.id,body,int(time.time())))
            if p.want_ack:
                ack=mesh_pb2.Data(portnum=portnums_pb2.ROUTING_APP,request_id=p.id,bitfield=1)
                ack.payload=mesh_pb2.Routing(error_reason=mesh_pb2.Routing.NONE).SerializeToString()
                self.channel_send(ack,sender,self.identity.next_packet_id(),False,False)

    def routing(self,p,d):
        sender=getattr(p,'from')
        if p.to!=self.local or not 0<sender<BROADCAST or not d.request_id: return
        r=mesh_pb2.Routing.FromString(d.payload)
        if r.WhichOneof('variant') not in (None,'error_reason'): return
        if r.error_reason==mesh_pb2.Routing.NONE:
            self.finish(sender,d.request_id,'acknowledged','Legacy routing ACK; not cryptographically verified')
        else:
            self.finish(sender,d.request_id,'failed',mesh_pb2.Routing.Error.Name(r.error_reason))

    def reset(self):
        with self.lock:
            self.identity.reset()
            with self.db() as c:
                c.execute("UPDATE dm_messages SET status='failed',reason='Local identity reset; delivery unknown' WHERE status='pending'")
            try: self.announce(force=True)
            except Exception: self.last_announce=float('-inf')

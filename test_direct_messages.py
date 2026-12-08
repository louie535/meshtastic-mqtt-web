import base64
import os
import pathlib
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from direct_messages import seal, open_packet, nonce

class TestIdentity:
    def __init__(self, directory, node_number, long_name, short_name):
        self.node_number=node_number
        self.hex_id=f'!{node_number:08x}'
        self.long_name,self.short_name=long_name,short_name
        self.counter=0
        self.reset()
    def reset(self):
        self.key=X25519PrivateKey.generate(); self.public_key=self.key.public_key().public_bytes_raw()
    def exchange(self,key): return self.key.exchange(X25519PublicKey.from_public_bytes(key))
    def next_packet_id(self): self.counter+=1; return self.counter
    def public_metadata(self): return {'fingerprint':self.public_key.hex()}

from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2

# Synthetic fixture settings only. No broker or radio connection occurs.
TMP = tempfile.TemporaryDirectory()
os.environ.update(MESH_NODE_ID='!12345678', MESH_CHANNEL='TestChannel',
                  MESH_PSK='AQ==', WEB_PASSWORD='synthetic-test-password',
                  DB_PATH=str(pathlib.Path(TMP.name)/'test.db'),
                  MQTT_USER='', MQTT_PASSWORD='', MQTT_TLS='false')
with patch('virtual_identity.VirtualIdentity',TestIdentity):
    import app
from direct_messages import DirectMessages

LOCAL=0x11223344
PEER=0x22334455
OTHER=0x33445566

class Tests(unittest.TestCase):
    def setUp(self):
        with app.db() as c:
            c.executescript('DELETE FROM dm_messages; DELETE FROM dm_contacts; DELETE FROM messages; DELETE FROM nodes;')
        self.identity=TestIdentity(None,LOCAL,'Local','L')
        self.peer=TestIdentity(None,PEER,'Peer','P')
        self.publish=Mock()
        self.publish.return_value.is_published.return_value=True
        self.channel=Mock()
        self.dm=DirectMessages(app.db,self.identity,self.publish,self.channel)
        self.dm.contact(PEER,mesh_pb2.User(id=f'!{PEER:08x}',long_name='Test peer',short_name='TP',public_key=self.peer.public_key))
        self.dm.contact(OTHER,mesh_pb2.User(long_name='No key'))
        self.auth={'Authorization':'Basic '+base64.b64encode(b'admin:synthetic-test-password').decode(),
                   'X-Mesh-Token':app.TOKEN}

    def packet(self, port, body, sender=PEER, dest=LOCAL, packet=42, pki=True, request=0):
        p=mesh_pb2.MeshPacket(to=dest,id=packet,pki_encrypted=pki)
        setattr(p,'from',sender)
        p.decoded.portnum=port
        p.decoded.payload=body
        p.decoded.request_id=request
        return p

    def test_wire_layout_and_tamper(self):
        self.assertEqual(nonce(0x11223344,0x55667788,b'1234').hex(),'88776655313233344433221100')
        wire=seal(self.identity,self.peer.public_key,LOCAL,42,b'hello',b'abcd')
        self.assertEqual(len(wire),17)
        self.assertEqual(wire[-4:],b'abcd')
        self.assertEqual(open_packet(self.peer,self.identity.public_key,LOCAL,42,wire),b'hello')
        from cryptography.exceptions import InvalidTag
        for altered in [bytes([wire[0]^1])+wire[1:],wire[:-1]+b'x']:
            with self.assertRaises(InvalidTag): open_packet(self.peer,self.identity.public_key,LOCAL,42,altered)

    def test_native_request_and_ack(self):
        identifier=self.dm.send(PEER,'hello')
        p,channel,wait=self.publish.call_args.args
        self.assertEqual(channel,'PKI')
        self.assertEqual(p.to,PEER)
        self.assertTrue(p.want_ack and p.pki_encrypted)
        self.assertEqual(mesh_pb2.Data.FromString(open_packet(self.peer,self.identity.public_key,LOCAL,p.id,p.encrypted)).payload,b'hello')
        self.assertEqual(self.dm.history(PEER)[0]['status'],'pending')
        for sender in (OTHER,PEER):
            ack=self.packet(portnums_pb2.ROUTING_APP,mesh_pb2.Routing(error_reason=mesh_pb2.Routing.NONE).SerializeToString(),sender=sender,request=identifier,pki=False)
            self.dm.routing(ack,ack.decoded)
            self.assertEqual(self.dm.history(PEER)[0]['status'],'pending' if sender==OTHER else 'acknowledged')

    def test_inbound_filter_dedup_read_ack(self):
        p=self.packet(portnums_pb2.TEXT_MESSAGE_APP,b'private')
        p.want_ack=True
        p.encrypted=seal(self.peer,self.identity.public_key,PEER,p.id,p.decoded.SerializeToString())
        self.dm.receive(p); self.dm.receive(p)
        self.dm.receive(self.packet(portnums_pb2.TEXT_MESSAGE_APP,b'forged',packet=43))
        p.to=0xffffffff; self.dm.receive(p)
        rows=self.dm.history(PEER)
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0]['body'],'private')
        self.assertFalse(rows[0]['is_read'])
        self.dm.mark_read(PEER,rows[0]['seq'])
        self.assertTrue(self.dm.history(PEER)[0]['is_read'])
        self.assertEqual(self.dm.history(OTHER),[])
        self.assertEqual(self.channel.call_args.args[0].request_id,42)

    def test_failure_timeout_and_identity_reset(self):
        first=self.dm.send(PEER,'first')
        ack=self.packet(portnums_pb2.ROUTING_APP,mesh_pb2.Routing(error_reason=mesh_pb2.Routing.NO_ROUTE).SerializeToString(),request=first,pki=False)
        self.dm.routing(ack,ack.decoded)
        self.assertEqual(self.dm.history(PEER)[0]['status'],'failed')
        self.dm.send(PEER,'second')
        with app.db() as c:
            c.execute("UPDATE dm_messages SET ts=? WHERE status='pending'",(int(time.time())-181,))
        self.assertEqual(self.dm.history(PEER)[1]['status'],'timeout')
        self.dm.send(PEER,'third')
        old=self.identity.public_key
        self.dm.reset()
        self.assertNotEqual(old,self.identity.public_key)
        self.assertEqual(self.dm.history(PEER)[2]['status'],'failed')
        self.assertEqual(self.channel.call_args.args[0].portnum,portnums_pb2.NODEINFO_APP)

    def test_broker_failure_and_late_ack(self):
        self.publish.return_value.is_published.return_value=False
        packet=self.dm.send(PEER,'not confirmed')
        self.assertEqual(self.dm.history(PEER)[0]['status'],'failed')
        self.publish.return_value.is_published.return_value=True
        packet=self.dm.send(PEER,'late')
        with app.db() as c:
            c.execute("UPDATE dm_messages SET ts=? WHERE packet=?",(int(time.time())-181,packet))
        self.assertEqual(self.dm.history(PEER)[1]['status'],'timeout')
        ack=self.packet(portnums_pb2.ROUTING_APP,mesh_pb2.Routing(error_reason=mesh_pb2.Routing.NONE).SerializeToString(),request=packet,pki=False)
        self.dm.routing(ack,ack.decoded)
        self.assertEqual(self.dm.history(PEER)[1]['status'],'acknowledged')

    def test_mqtt_pki_dispatch_and_discovery(self):
        node=mesh_pb2.User(id=f'!{PEER:08x}',long_name='Remote',public_key=self.peer.public_key)
        p=self.packet(portnums_pb2.NODEINFO_APP,node.SerializeToString(),dest=0xffffffff,pki=False)
        p.encrypted=app.crypt(p.decoded.SerializeToString(),PEER,p.id)
        envelope=mqtt_pb2.ServiceEnvelope(packet=p,channel_id=app.CHANNEL,gateway_id=f'!{PEER:08x}')
        app.on_message(None,None,Mock(payload=envelope.SerializeToString(),topic=app.TOPIC+'/!22334455'))
        self.assertEqual(app.dm.peer_key(PEER),self.peer.public_key)
        p=self.packet(portnums_pb2.TEXT_MESSAGE_APP,b'via MQTT',dest=app.NODE,packet=43)
        p.encrypted=seal(self.peer,app.identity.public_key,PEER,p.id,p.decoded.SerializeToString())
        envelope=mqtt_pb2.ServiceEnvelope(packet=p,channel_id='PKI',gateway_id=f'!{PEER:08x}')
        app.on_message(None,None,Mock(payload=envelope.SerializeToString(),topic=app.PKI_TOPIC+'/!22334455'))
        self.assertEqual(app.dm.history(PEER)[0]['body'],'via MQTT')

    def test_validation_and_key_pinning(self):
        for destination,message in [(LOCAL,'x'),(OTHER,'x'),(0xffffffff,'x'),(PEER,''),(PEER,'é'*101)]:
            with self.assertRaises(ValueError): self.dm.send(destination,message)
        self.publish.assert_not_called()
        self.dm.contact(PEER,mesh_pb2.User(public_key=X25519PrivateKey.generate().public_key().public_bytes_raw()))
        with self.assertRaises(ValueError): self.dm.send(PEER,'x')
        self.assertTrue(next(c for c in self.dm.contacts() if c['remote']==PEER)['conflict'])

    def test_web_auth_and_reset_confirmation(self):
        client=app.app.test_client()
        self.assertEqual(client.get('/api/dm/contacts').status_code,401)
        self.assertTrue(client.get('/api/dm/contacts',headers=self.auth).json['enabled'])
        self.assertEqual(client.post('/api/dm/identity/reset',headers=self.auth,json={}).status_code,400)
        self.assertEqual(client.post('/api/dm/identity/reset',headers={'Authorization':self.auth['Authorization']},json={'confirm':'RESET'}).status_code,403)
        with patch.object(app.dm,'announce'):
            self.assertEqual(client.post('/api/dm/identity/reset',headers=self.auth,json={'confirm':'RESET'}).status_code,200)
        self.assertEqual(client.post('/api/dm/!22334455/send',headers=self.auth,json={'text':'x'}).status_code,503)

    def test_channel_receive_and_send(self):
        packet=self.packet(portnums_pb2.TEXT_MESSAGE_APP,b'channel',dest=0xffffffff,pki=False)
        encrypted=app.crypt(packet.decoded.SerializeToString(),PEER,packet.id)
        packet.encrypted=encrypted
        envelope=mqtt_pb2.ServiceEnvelope(packet=packet,channel_id=app.CHANNEL,gateway_id='!22334455')
        message=Mock(payload=envelope.SerializeToString(),topic=app.TOPIC+'/!22334455')
        app.on_message(None,None,message)
        app.on_message(None,None,message)
        client=app.app.test_client()
        self.assertEqual(len(client.get('/api/state',headers=self.auth).json['messages']),1)
        self.assertEqual(client.get('/api/history',headers=self.auth).json['messages'][0]['body'],'channel')
        previous=app.client
        app.client=Mock()
        app.client.publish.return_value.is_published.return_value=True
        app.connected.set()
        try:
            result=client.post('/api/send',headers=self.auth,json={'text':'broadcast'})
            self.assertEqual(result.status_code,200)
            e=mqtt_pb2.ServiceEnvelope.FromString(app.client.publish.call_args.args[1])
            self.assertEqual(e.packet.to,0xffffffff)
            self.assertEqual(mesh_pb2.Data.FromString(app.crypt(e.packet.encrypted,app.NODE,e.packet.id)).payload,b'broadcast')
            self.assertEqual(len(client.get('/api/state',headers=self.auth).json['messages']),2)
        finally:
            app.client=previous
            app.connected.clear()

if __name__=='__main__':
    unittest.main()

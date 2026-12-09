"""Multi-channel tests; synthetic settings, SQLite and mocked MQTT only."""
import base64
import tempfile
import unittest
from unittest.mock import Mock, patch
from pathlib import Path
import subprocess
import sys
import os
from meshtastic.protobuf import mesh_pb2, mqtt_pb2, portnums_pb2
from test_direct_messages import app, TestIdentity

class ChannelTests(unittest.TestCase):
    def setUp(self):
        with app.db() as c:
            c.execute('DELETE FROM mesh_channels')
            c.execute('INSERT INTO mesh_channels(name,psk) VALUES (?,?)',(app.CHANNEL,app.KEY))
            c.execute('DELETE FROM node_channels')
            c.execute('DELETE FROM messages')
        self.web=app.app.test_client()
        self.auth={'Authorization':'Basic '+base64.b64encode(b'admin:synthetic-test-password').decode(),
                   'X-Mesh-Token':app.TOKEN}
        self.key=bytes(range(16))
        self.psk=base64.b64encode(self.key).decode()
        self.mqtt=Mock()
        self.mqtt.publish.return_value.is_published.return_value=True
        self.mqtt.publish.return_value.rc=0
        self.patcher=patch.object(app,'client',self.mqtt)
        self.patcher.start()
        app.connected.set()

    def tearDown(self):
        app.connected.clear()
        self.patcher.stop()
        with app.db() as c:
            c.execute('DELETE FROM mesh_channels')
            c.execute('INSERT INTO mesh_channels(name,psk) VALUES (?,?)',(app.CHANNEL,app.KEY))
            c.execute('DELETE FROM node_channels')
            c.execute('DELETE FROM messages')

    def add(self,name,psk=None,headers=None):
        return self.web.post('/api/channels',headers=self.auth if headers is None else headers,
                             json={'name':name,'psk':self.psk if psk is None else psk})

    def remove(self,name):
        return self.web.delete('/api/channels',headers=self.auth,json={'name':name})

    def state(self,channel=None):
        return self.web.get('/api/state',headers=self.auth,
                            query_string={'channel':channel} if channel else {}).json

    def receive(self,name,key,body,packet_id=90):
        sender=0x11223344
        p=mesh_pb2.MeshPacket(to=0xffffffff,id=packet_id)
        setattr(p,'from',sender)
        data=mesh_pb2.Data(portnum=portnums_pb2.TEXT_MESSAGE_APP,payload=body.encode())
        p.encrypted=app.crypt(data.SerializeToString(),sender,packet_id,key)
        e=mqtt_pb2.ServiceEnvelope(packet=p,channel_id=name,gateway_id='!11223344')
        app.on_message(None,None,Mock(payload=e.SerializeToString(),topic=f'{app.ROOT}/2/e/{name}/!11223344'))

    def test_limit_validation_and_auth(self):
        self.assertEqual(self.add('Extra',headers={}).status_code,401)
        self.assertEqual(self.add('Extra',headers={'Authorization':self.auth['Authorization']}).status_code,403)
        for name in ['bad/#','PKI','pki','', 'a'*65]:
            self.assertEqual(self.add(name).status_code,400)
        self.assertEqual(self.add('Extra','bad-key').status_code,400)
        for i in range(4):
            self.assertEqual(self.add('Extra'+str(i)).status_code,201)
        self.assertEqual(self.add('Extra0').status_code,400)
        self.assertEqual(self.add('Sixth').status_code,400)
        self.assertEqual(len(self.state()['channels']),5)
        listing=self.web.get('/api/channels',headers=self.auth)
        self.assertNotIn(self.psk,listing.get_data(as_text=True))
        self.assertNotIn(self.psk,self.web.get('/api/state',headers=self.auth).get_data(as_text=True))

    def test_send_receive_isolation_and_history(self):
        self.assertEqual(self.add('Second').status_code,201)
        self.receive(app.CHANNEL,app.KEY,'primary message',91)
        self.receive('Second',self.key,'second message',92)
        self.receive('Unknown',self.key,'ignored',93)
        self.assertEqual([m['body'] for m in self.state()['messages']],['primary message'])
        self.assertEqual([m['body'] for m in self.state('Second')['messages']],['second message'])
        result=self.web.post('/api/send',headers=self.auth,json={'text':'send second','channel':'Second'})
        self.assertEqual(result.status_code,200)
        topic,raw=self.mqtt.publish.call_args.args
        self.assertEqual(topic,f'{app.ROOT}/2/e/Second/{app.hex_id(app.NODE)}')
        e=mqtt_pb2.ServiceEnvelope.FromString(raw)
        self.assertEqual(e.channel_id,'Second')
        self.assertEqual(mesh_pb2.Data.FromString(app.crypt(e.packet.encrypted,app.NODE,e.packet.id,self.key)).payload,b'send second')
        history=self.web.get('/api/history?channel=Second',headers=self.auth).json['messages']
        self.assertEqual([m['body'] for m in history],['second message','send second'])
        self.assertEqual(self.web.post('/api/send',headers=self.auth,json={'text':'wrong','channel':'Unknown'}).status_code,400)

    def test_subscribe_remove_and_reconnect(self):
        self.assertEqual(self.add('Second').status_code,201)
        self.mqtt.subscribe.assert_any_call(f'{app.ROOT}/2/e/Second/#',qos=1)
        self.receive('Second',self.key,'preserved',95)
        self.assertEqual(self.remove('Second').status_code,200)
        self.mqtt.unsubscribe.assert_any_call(f'{app.ROOT}/2/e/Second/#')
        self.receive('Second',self.key,'not accepted',96)
        self.assertEqual(self.remove(app.CHANNEL).status_code,400)
        self.assertEqual(self.add('Second').status_code,201)
        self.assertEqual([m['body'] for m in self.state('Second')['messages']],['preserved'])
        self.assertEqual(self.remove(app.CHANNEL).status_code,200)
        self.assertEqual(self.state()['channel'],'Second')
        self.mqtt.subscribe.reset_mock()
        app.on_connect(self.mqtt,None,None,0,None)
        self.mqtt.subscribe.assert_any_call(f'{app.ROOT}/2/e/Second/#',qos=1)
        self.mqtt.subscribe.assert_any_call(app.PKI_TOPIC+'/#',qos=1)
        self.assertNotIn(((app.TOPIC+'/#',),{'qos':1}),[(c.args,c.kwargs) for c in self.mqtt.subscribe.call_args_list])

    def test_offline_management(self):
        app.connected.clear()
        self.assertEqual(self.add('Offline').status_code,201)
        self.mqtt.subscribe.assert_not_called()
        self.assertEqual(self.state()['channels'],[app.CHANNEL,'Offline'])
        app.on_connect(self.mqtt,None,None,0,None)
        self.mqtt.subscribe.assert_any_call(f'{app.ROOT}/2/e/Offline/#',qos=1)

    def test_legacy_database_migration_and_saved_list(self):
        with tempfile.TemporaryDirectory() as temp:
            dbfile=str(Path(temp)/'legacy.db')
            import sqlite3
            c=sqlite3.connect(dbfile)
            c.execute('CREATE TABLE messages(seq INTEGER PRIMARY KEY,sender INTEGER,packet INTEGER,recipient INTEGER,body TEXT,ts INTEGER,direction TEXT,UNIQUE(sender,packet))')
            c.execute("INSERT INTO messages VALUES (1,123,42,4294967295,'legacy',0,'received')")
            c.commit(); c.close()
            script="""
import os
from unittest.mock import Mock,patch
from virtual_identity import VirtualIdentity
with patch('virtual_identity.VirtualIdentity') as identity:
    identity.return_value.node_number=0x12345678
    import app
    with app.db() as c:
        assert c.execute('SELECT channel FROM messages').fetchone()[0]=='TestChannel'
        assert app.channel_names()==['TestChannel']
        c.execute("INSERT INTO mesh_channels(name,psk) VALUES ('Second',?)",(b'',))
        c.execute("DELETE FROM mesh_channels WHERE name='TestChannel'")
"""
            env=dict(os.environ,DB_PATH=dbfile)
            first=subprocess.run([sys.executable,'-c',script],env=env,capture_output=True,text=True)
            self.assertEqual(first.returncode,0,first.stderr)
            second=subprocess.run([sys.executable,'-c',"from unittest.mock import patch\nwith patch('virtual_identity.VirtualIdentity') as identity:\n identity.return_value.node_number=0x12345678\n import app\n assert app.channel_names()==['Second']"],env=env,capture_output=True,text=True)
            self.assertEqual(second.returncode,0,second.stderr)

if __name__=='__main__': unittest.main()

const $=id=>document.getElementById(id), box=$('messages');
let token='',online=false,last='',busy=false,older=[],latest=[],channels=[],selected='',generation=0,requestId=0,managing=false;
const bytes=()=>new TextEncoder().encode($('text').value).length;
function controls(){
    $('count').textContent=bytes()+' / 200 bytes';
    $('send').disabled=!online||!selected||busy||!$('text').value.trim()||bytes()>200;
    $('channel-add-btn').disabled=!token||managing||channels.length>=5;
    $('channel-remove').disabled=!token||managing||channels.length<=1||!selected;
}
function id(n){return '!'+n.toString(16).padStart(8,'0')}
function switchChannel(name){
    if(selected===name)return;
    selected=name; generation++; older=[]; latest=[]; last='';
    box.textContent='Loading messages…'; $('text').value=''; $('dest').value=''; $('error').textContent='';
}
function renderChannels(names){
    const control=$('channel-select');
    if(JSON.stringify(channels)!==JSON.stringify(names)){
        channels=names; control.replaceChildren(...names.map(name=>new Option(name,name)));
    }
    control.value=selected; $('channel').textContent=channels.length+' / 5 channels';
}
function renderMessages(){
    let merged=[...new Map([...older,...latest].map(m=>[m.seq,m])).values()].sort((a,b)=>a.seq-b.seq);
    let stamp=JSON.stringify(merged);
    if(stamp===last)return;
    let bottom=box.scrollHeight-box.scrollTop-box.clientHeight<100||!last;
    box.replaceChildren();
    for(let m of merged){
        let item=document.createElement('div');item.className='msg '+(m.direction==='published'?'out':'');
        let meta=document.createElement('div');meta.className='meta';
        meta.textContent=(m.direction==='published'?'You · published':(m.name||id(m.sender)))+' · '+new Date(m.ts*1000).toLocaleString()+(m.recipient!==4294967295?' · DM':'');
        let body=document.createElement('div');body.textContent=m.body;item.append(meta,body);box.append(item);
    }
    if(!merged.length)box.textContent='No messages yet. Waiting for channel traffic.';
    if(bottom)box.scrollTop=box.scrollHeight;last=stamp;
}
async function refresh(){
    const g=generation, serial=++requestId;
    try{
        let r=await fetch('/api/state?channel='+encodeURIComponent(selected));
        if(!r.ok)throw Error();let s=await r.json();
        if(g!==generation||serial!==requestId)return;
        token=s.token;online=s.connected;
        switchChannel(s.channel);renderChannels(s.channels);
        $('identity').textContent=s.name+' · '+s.node+' · '+s.channel;
        $('status').textContent=online?'● MQTT connected':'○ MQTT offline';$('status').style.color=online?'#70e1bb':'#ffb6a8';
        latest=s.messages;renderMessages();
    }catch(e){if(serial===requestId){online=false;$('status').textContent='○ Server unavailable'}}
    controls();
}
$('channel-select').addEventListener('change',()=>{switchChannel($('channel-select').value);controls();refresh()});
async function manage(method,data){
    managing=true;controls();$('channel-error').textContent='';
    try{
        let r=await fetch('/api/channels',{method,headers:{'Content-Type':'application/json','X-Mesh-Token':token},body:JSON.stringify(data)});
        let result=await r.json();if(!r.ok)throw Error(result.error||'Channel update failed');
        if(method==='POST'){$('channel-name').value='';$('channel-psk').value='';switchChannel(data.name)}
        else if(selected===data.name){switchChannel(result.channels[0])}
        renderChannels(result.channels);await refresh();
    }catch(e){$('channel-error').textContent=e.message}
    finally{$('channel-psk').value='';managing=false;controls()}
}
$('channel-add').addEventListener('submit',e=>{e.preventDefault();if(!managing)manage('POST',{name:$('channel-name').value.trim(),psk:$('channel-psk').value.trim()})});
$('channel-remove').addEventListener('click',()=>{const name=selected;if(!managing&&channels.length>1&&confirm('Remove '+name+'? Its message history will be kept.'))manage('DELETE',{name})});
$('older').addEventListener('click',async()=>{
    const g=generation,name=selected;let first=[...older,...latest].reduce((n,m)=>Math.min(n,m.seq),Infinity);
    try{let r=await fetch('/api/history?channel='+encodeURIComponent(name)+(Number.isFinite(first)?'&before='+first:''));
        if(!r.ok)throw Error('History unavailable');let s=await r.json();if(g!==generation)return;
        if(!s.messages.length){$('error').textContent='No older messages.';return}
        older=[...s.messages,...older];renderMessages();box.scrollTop=0;
    }catch(e){if(g===generation)$('error').textContent=e.message}
});
$('text').addEventListener('input',controls);
$('form').addEventListener('submit',async e=>{
    e.preventDefault();if(busy||!selected)return;
    const g=generation,name=selected,body=$('text').value;busy=true;controls();$('error').textContent='';
    try{
        let r=await fetch('/api/send',{method:'POST',headers:{'Content-Type':'application/json','X-Mesh-Token':token},body:JSON.stringify({text:body,to:$('dest').value.trim(),channel:name})});
        let s=await r.json();if(!r.ok)throw Error(s.error||'Send failed');
        if(g===generation&&$('text').value===body)$('text').value='';await refresh();
    }catch(e){if(g===generation)$('error').textContent=e.message}
    finally{busy=false;controls()}
});
async function poll(){await refresh();setTimeout(poll,2000)}poll();

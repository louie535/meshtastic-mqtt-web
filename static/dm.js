/* Separate conversation polling; channel UI remains independent. */
(() => {
    const el = id => document.getElementById(id);
    const peer = el('dm-peer'), box = el('dm-history'), input = el('dm-text');
    let selected = '', contacts = [], online = false, busy = false, older = [], latest = [], stamp = '', generation = 0;
    const node = n => '!' + n.toString(16).padStart(8, '0');
    const current = () => contacts.find(c => node(c.remote) === selected);
    const endpoint = path => '/api/dm/' + encodeURIComponent(selected) + '/' + path;
    const all = () => [...new Map([...older,...latest].map(m => [m.seq,m])).values()].sort((a,b)=>a.seq-b.seq);
    async function api(path, options) {
        const r = await fetch(path,options);
        const data = await r.json();
        if (!r.ok) throw Error(data.error || 'Direct-message request failed');
        return data;
    }
    function post(path, data) {
        return api(path,{method:'POST',headers:{'Content-Type':'application/json','X-Mesh-Token':token},body:JSON.stringify(data)});
    }
    function controls() {
        const count = new TextEncoder().encode(input.value).length;
        el('dm-count').textContent = count + ' / 200 bytes';
        el('dm-send').disabled = !online || !current()?.available || busy || !input.value.trim() || count>200;
        el('dm-older').disabled = !selected || !all().length;
        el('dm-key').textContent = !selected ? 'Choose a known node' :
            current()?.available ? 'Public key available (not independently verified)' :
            current()?.has_key ? 'Key changed or unavailable — sending blocked' : 'Public key unavailable';
    }
    function render() {
        const rows = all(), next = JSON.stringify(rows);
        if (next === stamp) return;
        const bottom = !stamp || box.scrollHeight-box.scrollTop-box.clientHeight<100;
        box.replaceChildren();
        for (const m of rows) {
            const item = document.createElement('div'), meta = document.createElement('div'), body = document.createElement('div');
            item.className = 'msg ' + (m.direction === 'sent' ? 'out' : '');
            meta.className = 'meta';
            meta.textContent = (m.direction === 'sent' ? 'You' : current()?.long_name || selected) +
                ' · ' + new Date(m.ts*1000).toLocaleString() + ' · ' + m.status + (m.reason ? ' — '+m.reason : '');
            body.textContent = m.body;
            item.append(meta,body); box.append(item);
        }
        if (!rows.length) box.textContent = selected ? 'No messages in this conversation.' : 'Choose a node to open a conversation.';
        if (bottom) box.scrollTop=box.scrollHeight;
        stamp = next;
    }
    async function refreshHistory() {
        if (!selected) { render(); return; }
        const g = generation, contact = selected, url = endpoint('history');
        const data = await api(url);
        if (g !== generation || contact !== selected) return;
        latest = data.messages;
        render();
        const unread = latest.filter(m => !m.is_read && m.direction === 'received');
        if (unread.length && !document.hidden && token) {
            await post(endpoint('read'),{through:Math.max(...unread.map(m=>m.seq))});
        }
    }
    async function poll() {
        try {
            const data = await api('/api/dm/contacts');
            online = data.connected; contacts = data.contacts;
            el('dm-status').textContent = (online ? '● MQTT connected' : '○ MQTT offline') + ' · ' + data.node;
            el('dm-identity').textContent='Identity fingerprint: '+data.identity.fingerprint.slice(0,16)+'…';
            peer.replaceChildren(new Option('Select node…',''));
            for (const c of contacts) {
                const name = c.long_name || c.short_name || node(c.remote);
                peer.add(new Option(name+' · '+node(c.remote)+(c.unread?' ('+c.unread+' unread)':''),node(c.remote)));
            }
            peer.value = selected;
            await refreshHistory();
        } catch (_) {
            online = false; el('dm-status').textContent = '○ Direct-message service unavailable';
        } finally { controls(); setTimeout(poll,2000); }
    }
    peer.addEventListener('change', async () => {
        selected=peer.value; generation++; older=[]; latest=[]; stamp=''; input.value='';
        el('dm-error').textContent=''; render(); controls();
        try { await refreshHistory(); } catch(e) { el('dm-error').textContent=e.message; }
    });
    el('dm-older').addEventListener('click', async () => {
        const rows=all(), g=generation;
        if (!rows.length) return;
        try {
            const data=await api(endpoint('history')+'?before='+rows[0].seq);
            if (g !== generation) return;
            if (!data.messages.length) { el('dm-error').textContent='No older messages.'; return; }
            older=[...data.messages,...older]; render(); box.scrollTop=0;
            const unread=data.messages.filter(m=>!m.is_read && m.direction==='received');
            if (unread.length && token && !document.hidden) await post(endpoint('read'),{through:Math.max(...unread.map(m=>m.seq))});
        } catch(e) { el('dm-error').textContent=e.message; }
    });
    input.addEventListener('input', controls);
    el('dm-form').addEventListener('submit', async e => {
        e.preventDefault();
        if (busy || !selected || !current()?.available) return;
        const g=generation, body=input.value, url=endpoint('send');
        busy=true; controls(); el('dm-error').textContent='';
        try {
            await post(url,{text:body});
            if (g===generation) { if(input.value===body) input.value=''; await refreshHistory(); }
        } catch(e) { el('dm-error').textContent=e.message; }
        finally { busy=false; controls(); }
    });
    el('dm-reset').addEventListener('click',async()=>{
        if (!confirm('Rotate your virtual PKI key? Existing peers may need to remove the old node key and rediscover it. Pending DMs will fail; history is kept.')) return;
        if (prompt('Type RESET to confirm identity rotation') !== 'RESET') return;
        const button=el('dm-reset'); button.disabled=true;
        try { await post('/api/dm/identity/reset',{confirm:'RESET'}); el('dm-error').textContent='Identity rotated. Peers must rediscover the new key.'; }
        catch(e) { el('dm-error').textContent=e.message; }
        finally { button.disabled=false; }
    });
    poll();
})();

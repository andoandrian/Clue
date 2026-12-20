'use strict';
const app=document.querySelector('#app'), toastEl=document.querySelector('#toast'), fileInput=document.querySelector('#fileInput');
const STORE='clue.vault.1', FORMAT='clue-encrypted-vault', ITERATIONS=600000, MAX_SIZE=4*1024*1024;
const CATEGORIES=['Réseaux sociaux','Banques et finances','E-mail et cloud','Professionnel','Administration','Shopping','Divertissement','Famille','Autre'];
const LEVELS=['Courant','Confidentiel','Sensible'];
let key=null,vault=null,recorded=null,screen='home',filter='all',category='all',query='',activeId=null,epoch=0,busy=false,idleTimer,toastTimer;
const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true});
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const b64=bytes=>{let s='';for(let i=0;i<bytes.length;i+=8192)s+=String.fromCharCode(...bytes.subarray(i,i+8192));return btoa(s)};
const from64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const random=n=>crypto.getRandomValues(new Uint8Array(n));
const aad=enc.encode(FORMAT+':1');
const storageRaw=()=>localStorage.getItem(STORE);
const today=()=>new Date().toISOString().slice(0,10);
const two=a=>a===true?'Activée':a===false?'Non activée':'Non renseignée';
const logo='<img src="./icons/icon-192.png" alt="">';
const validEnvelope=o=>o&&o.format===FORMAT&&o.version===1&&o.kdf==='PBKDF2-SHA256'&&o.iterations===ITERATIONS&&o.cipher==='AES-256-GCM'&&typeof o.salt==='string'&&typeof o.iv==='string'&&typeof o.data==='string'&&o.data.length<=MAX_SIZE&&from64(o.salt).length===16&&from64(o.iv).length===12&&from64(o.data).length>=16;
function parseEnvelope(raw){if(typeof raw!=='string'||raw.length>MAX_SIZE+1024)throw Error('Sauvegarde invalide ou trop volumineuse.');const o=JSON.parse(raw);if(!validEnvelope(o))throw Error('Format de sauvegarde incompatible.');return o;}
function validateVault(v){
 if(!v||v.version!==1||!Array.isArray(v.entries)||v.entries.length>10000)throw Error('Données incompatibles.');
 const ids=new Set();for(const e of v.entries){
  if(!e||typeof e.id!=='string'||ids.has(e.id)||!e.id||typeof e.name!=='string'||!e.name.trim()||e.name.length>100||![1,2,3].includes(e.level)||!CATEGORIES.includes(e.category)||typeof e.identifier!=='string'||e.identifier.length>140||typeof e.hint!=='string'||e.hint.length>1000||!e.hint.trim()||typeof e.note!=='string'||e.note.length>2000||typeof e.favorite!=='boolean'||![true,false,null].includes(e.twofa)||typeof e.date!=='string'||(e.date!==''&&!/^\d{4}-\d{2}-\d{2}$/.test(e.date))||typeof e.updated!=='number'||!Number.isFinite(e.updated))throw Error('Fiche incompatible.');
  ids.add(e.id);
 }
 return v;
}
async function derive(pass,salt){
 const material=await crypto.subtle.importKey('raw',enc.encode(pass),'PBKDF2',false,['deriveKey']);
 return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITERATIONS,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function encrypt(k,v,salt){
 const iv=random(12), data=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:aad,tagLength:128},k,enc.encode(JSON.stringify(v))));
 const envelope={format:FORMAT,version:1,kdf:'PBKDF2-SHA256',iterations:ITERATIONS,cipher:'AES-256-GCM',salt:b64(salt),iv:b64(iv),data:b64(data)};
 const raw=JSON.stringify(envelope); if(raw.length>MAX_SIZE)throw Error('Coffre trop volumineux.');
 return raw;
}
async function decrypt(k,e){const plain=await crypto.subtle.decrypt({name:'AES-GCM',iv:from64(e.iv),additionalData:aad,tagLength:128},k,from64(e.data));return validateVault(JSON.parse(dec.decode(plain)));}
function message(t){toastEl.textContent=t;clearTimeout(toastTimer);toastTimer=setTimeout(()=>toastEl.textContent='',3400)}
function fail(t){const el=document.querySelector('.error');if(el)el.textContent=t;else message(t)}
function setBusy(v){busy=v;document.querySelectorAll('button[type="submit"]').forEach(b=>b.disabled=v)}
function lock(){epoch++;clearTimeout(idleTimer);key=null;vault=null;recorded=null;busy=false;screen='home';filter='all';category='all';query='';activeId=null;fileInput.value='';toastEl.textContent='';renderLocked()}
function touch(){if(!key)return;clearTimeout(idleTimer);idleTimer=setTimeout(lock,3*60*1000)}
function onSession(k,v,raw){key=k;vault=v;recorded=raw;screen='home';filter='all';category='all';query='';render();touch()}
function renderLocked(){
 let has;
 try{has=storageRaw()!==null}catch{app.innerHTML='<div class="unlockScreen"><div class="unlockCard"><h1>Stockage indisponible</h1><p>Le navigateur bloque le stockage local. Clue ne peut pas enregistrer de données.</p></div></div>';return}
 if(!window.isSecureContext||!window.crypto?.subtle){app.innerHTML='<div class="unlockScreen"><div class="unlockCard"><h1>Connexion sécurisée nécessaire</h1><p>Ouvre Clue depuis un site HTTPS. Le chiffrement n’est pas disponible ici.</p></div></div>';return}
 app.innerHTML='<div class="unlockScreen"><div class="unlockBrand">'+logo+'<strong>Clue</strong><p>Les indices, pas les secrets.</p></div><div class="unlockCard">'+
 (has?'<h1>Ton coffre est verrouillé.</h1><p class="muted">Retrouve tes indices avec ta phrase secrète.</p><form id="unlockForm" autocomplete="off"><div class="field"><label for="master">Phrase secrète</label><input id="master" type="password" autocomplete="off" required maxlength="256" placeholder="Ta phrase secrète"></div><p class="error" role="alert"></p><button class="primary full" type="submit">Déverrouiller</button></form><button class="linkBtn" data-action="reset">Phrase oubliée / effacer le coffre</button>':
 '<h1>Bienvenue dans Clue.</h1><p class="muted">Crée ton coffre d’indices personnel.</p><form id="setupForm" autocomplete="off"><div class="field"><label for="master">Phrase secrète</label><input id="master" type="password" autocomplete="new-password" required minlength="12" maxlength="256" placeholder="Au moins 12 caractères"><span class="hint">Choisis une phrase longue, unique et que tu peux retenir.</span></div><div class="field"><label for="confirm">Confirmer la phrase</label><input id="confirm" type="password" autocomplete="new-password" minlength="12" maxlength="256" required></div><p class="small">Sans cette phrase, tes indices ne pourront pas être récupérés. N’enregistre jamais de mot de passe, PIN ou code bancaire.</p><p class="error" role="alert"></p><button class="primary full" type="submit">Créer mon coffre</button></form><button class="linkBtn" data-action="import">Restaurer une sauvegarde</button>')+
 '</div><p class="unlockFooter">Chiffrement local · Aucun compte · Aucun envoi des indices</p></div>';
}
const pill=l=>'<span class="pill lv'+l+'"><span class="dot"></span>Niveau '+l+'</span>';
const header=()=>'<header class="topbar"><div class="brand">'+logo+'Clue</div><button class="lockBtn" data-action="lock" aria-label="Verrouiller le coffre" title="Verrouiller le coffre">🔒</button></header>';
const nav=()=>'<nav class="nav" aria-label="Navigation">'+[['home','⌂','Accueil'],['list','▤','Répertoire'],['settings','⚙','Paramètres']].map(([v,i,l])=>'<button data-action="nav" data-value="'+v+'" class="'+(screen===v?'active':'')+'"><span class="navicon" aria-hidden="true">'+i+'</span>'+l+'</button>').join('')+'</nav>';
const empty=(t,d)=>'<div class="empty"><span class="symbol" aria-hidden="true">✧</span><h3>'+esc(t)+'</h3><p class="muted">'+esc(d)+'</p></div>';
function record(e){return '<button class="record" data-action="detail" data-id="'+esc(e.id)+'"><span class="letter">'+esc([...e.name][0]?.toUpperCase()||'?')+'</span><span class="record-main"><strong>'+esc(e.name)+(e.favorite?' <span class="fav">★</span>':'')+'</strong><small>'+esc(e.category)+'</small></span>'+pill(e.level)+'<span class="chev" aria-hidden="true">›</span></button>'}
function sorted(){return [...vault.entries].sort((a,b)=>Number(b.favorite)-Number(a.favorite)||b.updated-a.updated)}
function home(){
 let entries=sorted();return '<section class="section homeLevels"><div class="sectionhead"><h2>Mes niveaux</h2></div><div class="levelgrid">'+LEVELS.map((l,i)=>'<button data-action="level" data-value="'+(i+1)+'" class="levelcard">'+pill(i+1)+'<strong>'+entries.filter(e=>e.level===i+1).length+'</strong><span>'+l+'</span></button>').join('')+'</div><button class="add" data-action="new"><span class="plus">+</span> Ajouter un accès</button></section><section class="section"><div class="sectionhead"><h2>Mes favoris</h2><button data-action="favorites">Voir tout</button></div>'+(entries.some(e=>e.favorite)?entries.filter(e=>e.favorite).slice(0,4).map(record).join(''):empty('Aucun favori','Ajoute une étoile à tes indices importants.'))+'</section><section class="section"><div class="sectionhead"><h2>Récemment ajoutés</h2><button data-action="nav" data-value="list">Voir tout</button></div>'+(entries.length?[...entries].sort((a,b)=>b.updated-a.updated).slice(0,4).map(record).join(''):empty('Ton coffre est prêt','Commence par un service que tu utilises régulièrement.'))+'</section><p class="privacy">Tes indices restent sur cet appareil.</p>';
}
function listResults(){
 const q=query.trim().toLocaleLowerCase('fr'), results=sorted().filter(e=>(filter==='all'||filter==='fav'&&e.favorite||Number(filter)===e.level)&&(category==='all'||e.category===category)&&(!q||[e.name,e.category,e.identifier,e.hint,e.note].some(s=>s.toLocaleLowerCase('fr').includes(q))));
 return '<p class="count">'+results.length+' indice'+(results.length===1?'':'s')+'</p>'+(results.length?results.map(record).join(''):empty('Aucun résultat','Essaie un autre filtre ou ajoute un indice.'));
}
function list(){
 return '<div class="pagehead"><h1>Répertoire</h1><button class="iconBtn" data-action="new" aria-label="Ajouter un accès">+</button></div><input id="search" class="search" type="search" placeholder="Rechercher un accès…" value="'+esc(query)+'" autocomplete="off" aria-label="Rechercher"><div class="filters">'+[['all','Tous'],['1','Niveau 1'],['2','Niveau 2'],['3','Niveau 3'],['fav','★ Favoris']].map(([v,l])=>'<button data-action="filter" data-value="'+v+'" class="'+(filter===v?'selected':'')+'">'+l+'</button>').join('')+'</div><select id="categoryFilter" class="select" aria-label="Filtrer par catégorie"><option value="all">Toutes les catégories</option>'+CATEGORIES.map(c=>'<option '+(category===c?'selected':'')+'>'+esc(c)+'</option>').join('')+'</select><div id="results">'+listResults()+'</div>';
}
function newEntry(){return {name:'',level:filter==='1'||filter==='2'||filter==='3'?Number(filter):1,category:'Réseaux sociaux',identifier:'',hint:'',note:'',favorite:false,twofa:null,date:''}}
function editor(){
 const e=vault.entries.find(x=>x.id===activeId)||newEntry(), edit=!!activeId;
 return '<button class="back" data-action="'+(edit?'detail':'backList')+'" data-id="'+esc(activeId||'')+'">‹ Retour</button><h1>'+ (edit?'Modifier l’indice':'Nouvel accès')+'</h1><div class="section warning">Ne saisis jamais un mot de passe, un PIN, un code de récupération ou une suite permettant de les déduire.</div><form id="entryForm" class="panel fields" autocomplete="off"><div class="field"><label for="name">Application ou service</label><input id="name" name="name" required maxlength="100" value="'+esc(e.name)+'" placeholder="Ex. Instagram"></div><div class="field"><span>Niveau</span><div class="levelchoices">'+LEVELS.map((l,i)=>'<label class="levelchoice"><input type="radio" name="level" value="'+(i+1)+'" '+(e.level===i+1?'checked':'')+'><div><strong>Niveau '+(i+1)+'</strong><br>'+l+'</div></label>').join('')+'</div></div><div class="field"><label for="category">Catégorie</label><select id="category" name="category">'+CATEGORIES.map(c=>'<option '+(e.category===c?'selected':'')+'>'+esc(c)+'</option>').join('')+'</select></div><div class="field"><label for="identifier">Repère d’identifiant (facultatif)</label><input id="identifier" name="identifier" maxlength="140" value="'+esc(e.identifier)+'" placeholder="Ex. Mon e-mail perso"></div><div class="field"><label for="hint">Mon indice personnel</label><textarea id="hint" name="hint" required maxlength="1000" placeholder="Un souvenir, un repère qui n’a de sens que pour toi…">'+esc(e.hint)+'</textarea></div><div class="field"><label for="note">Notes (facultatif)</label><textarea id="note" name="note" maxlength="2000" placeholder="Notes sans données secrètes">'+esc(e.note)+'</textarea></div><div class="field"><label for="twofa">Double authentification</label><select id="twofa" name="twofa"><option value="" '+(e.twofa===null?'selected':'')+'>Non renseignée</option><option value="yes" '+(e.twofa===true?'selected':'')+'>Activée</option><option value="no" '+(e.twofa===false?'selected':'')+'>Non activée</option></select></div><div class="field"><label for="date">Dernière modification du mot de passe (facultatif)</label><input id="date" name="date" type="date" value="'+esc(e.date)+'"></div><label class="check"><input type="checkbox" name="favorite" '+(e.favorite?'checked':'')+'> Ajouter aux favoris</label><p class="error" role="alert"></p><button class="primary full" type="submit">Enregistrer l’indice</button></form>';
}
function kv(k,v){return '<div class="kv"><dt>'+esc(k)+'</dt><dd>'+esc(v||'—')+'</dd></div>'}
function detail(){
 const e=vault.entries.find(x=>x.id===activeId);if(!e){screen='list';return list()}
 return '<button class="back" data-action="backList">‹ Répertoire</button><div class="detailTitle"><span class="letter">'+esc([...e.name][0]?.toUpperCase()||'?')+'</span><div><h1>'+esc(e.name)+'</h1><div class="tagline">'+esc(e.category)+(e.favorite?' · ★ Favori':'')+'</div></div></div><div class="section"><div class="panel">'+pill(e.level)+' <span class="small">'+LEVELS[e.level-1]+'</span><dl>'+kv('Repère d’identifiant',e.identifier)+kv('Indice personnel',e.hint)+kv('Notes',e.note)+kv('Double authentification',two(e.twofa))+kv('Dernier changement du mot de passe',e.date?new Date(e.date+'T12:00:00').toLocaleDateString('fr-FR'):null)+'</dl></div><div class="actions detailActions"><button class="primary" data-action="edit">Modifier</button><button class="secondary" data-action="toggleFav">'+(e.favorite?'★ Retirer favori':'☆ Ajouter favori')+'</button></div><button class="linkBtn" data-action="delete">Supprimer cet indice</button></div>';
}
function settings(){
 return '<div class="pagehead"><h1>Paramètres</h1></div><section class="panel"><h2>Sécurité</h2><p class="muted">Clue se verrouille après 3 minutes d’inactivité ou lorsque tu quittes l’application.</p><div class="settings-row"><button class="secondary" data-action="lock">🔒 Verrouiller maintenant</button><button class="secondary" data-action="change">Changer ma phrase secrète</button></div></section><section class="panel"><h2>Sauvegarde</h2><p class="muted">Exporte une copie chiffrée de ton coffre et conserve-la dans un endroit sûr. Pour la restaurer, il faut la phrase utilisée lors de l’export.</p><div class="settings-row"><button class="primary" data-action="export">Exporter ma sauvegarde</button></div><p class="privacy">La suppression des données du navigateur peut effacer le coffre. Aucun serveur ne conserve de copie.</p></section><section class="panel"><h2>À propos de Clue</h2><p class="muted">Version 1.1 · Chiffrement local AES-GCM 256 bits, phrase secrète dérivée avec PBKDF2. Aucun compte ni synchronisation. Cette application personnelle n’a pas fait l’objet d’un audit indépendant.</p><div class="divider"></div><p class="small muted">Les trois niveaux servent au classement, pas à définir trois mots de passe communs. Ne conserve pas de secrets bancaires, mots de passe complets, codes ou informations permettant de les reconstituer.</p></section>';
}
function change(){
 return '<button class="back" data-action="nav" data-value="settings">‹ Paramètres</button><h1>Changer ma phrase secrète</h1><section class="section panel"><form id="changeForm" class="fields" autocomplete="off"><div class="field"><label for="old">Phrase actuelle</label><input id="old" type="password" autocomplete="off" required maxlength="256"></div><div class="field"><label for="master">Nouvelle phrase</label><input id="master" type="password" autocomplete="new-password" minlength="12" maxlength="256" required><span class="hint">Au moins 12 caractères, unique.</span></div><div class="field"><label for="confirm">Confirmer</label><input id="confirm" type="password" autocomplete="new-password" minlength="12" maxlength="256" required></div><p class="small muted">Les anciennes sauvegardes restent protégées par l’ancienne phrase.</p><p class="error" role="alert"></p><button class="primary full" type="submit">Modifier la phrase</button></form></section>';
}
function render(){
 if(!key||!vault){renderLocked();return;}
 const content={home,list,editor,detail,settings,change}[screen]||home;
 app.innerHTML='<div class="shell">'+header()+content()+nav()+'</div>';
 window.scrollTo(0,0);
}
function goto(s){screen=s;render()}
async function persist(next,newKey=key,newSalt=null){
 const session=epoch, current=recorded;
 const salt=newSalt||from64(parseEnvelope(current).salt);
 const raw=await encrypt(newKey,validateVault(next),salt);
 if(session!==epoch||!key)throw Error('Le coffre a été verrouillé.');
 if(storageRaw()!==current){lock();throw Error('Le coffre a changé dans une autre fenêtre.');}
 localStorage.setItem(STORE,raw);recorded=raw;key=newKey;vault=next;
}
function entryFrom(form){
 const f=new FormData(form);const original=vault.entries.find(x=>x.id===activeId);
 return {id:original?.id||crypto.randomUUID(),name:String(f.get('name')).trim(),level:Number(f.get('level')),category:String(f.get('category')),identifier:String(f.get('identifier')).trim(),hint:String(f.get('hint')).trim(),note:String(f.get('note')).trim(),favorite:f.has('favorite'),twofa:f.get('twofa')==='yes'?true:f.get('twofa')==='no'?false:null,date:String(f.get('date')),updated:Date.now()};
}
app.addEventListener('submit',async ev=>{
 ev.preventDefault();if(busy)return;
 const form=ev.target, formId=form.id, session=epoch;setBusy(true);try{
  if(formId==='setupForm'){
   const pass=form.querySelector('#master').value, confirm=form.querySelector('#confirm').value;
   if(pass.length<12||pass!==confirm)throw Error('Les phrases doivent être identiques et contenir au moins 12 caractères.');
   const salt=random(16),k=await derive(pass,salt), v={version:1,entries:[]}, raw=await encrypt(k,v,salt);
   if(epoch!==session)return;if(storageRaw()!==null)throw Error('Un coffre existe déjà. Recharge Clue.');
   localStorage.setItem(STORE,raw);onSession(k,v,raw);message('Ton coffre est prêt.');
  }else if(formId==='unlockForm'){
   const raw=storageRaw(), envelope=parseEnvelope(raw);
   let k,v;try{k=await derive(form.querySelector('#master').value,from64(envelope.salt));v=await decrypt(k,envelope)}catch{throw Error('Phrase secrète incorrecte ou sauvegarde endommagée.')}
   if(session!==epoch)return;if(storageRaw()!==raw)throw Error('Le coffre a changé. Réessaie.');onSession(k,v,raw);
  }else if(formId==='entryForm'&&key){
   const e=entryFrom(form);if(!e.name||!e.hint)throw Error('Le service et l’indice sont obligatoires.');
   const next={...vault,entries:[...vault.entries.filter(x=>x.id!==e.id),e]};await persist(next);
   if(session!==epoch)return;activeId=e.id;goto('detail');message('Indice enregistré.');
  }else if(formId==='changeForm'&&key){
   const old=form.querySelector('#old').value,p=form.querySelector('#master').value,c=form.querySelector('#confirm').value;
   if(p.length<12||p!==c)throw Error('Vérifie la nouvelle phrase et sa confirmation.');
   const e=parseEnvelope(recorded);try{await decrypt(await derive(old,from64(e.salt)),e)}catch{throw Error('Phrase actuelle incorrecte.')}
   const salt=random(16),k=await derive(p,salt);if(session!==epoch)return;
   await persist(vault,k,salt);if(session!==epoch)return;goto('settings');message('Phrase modifiée. Pense à refaire une sauvegarde.');
  }
 }catch(e){if(session===epoch)fail(e.message==='QuotaExceededError'?'Stockage insuffisant.':e.message||'Opération impossible.')}
 finally{if(session===epoch)setBusy(false)}
});
function exportBackup(){
 const raw=storageRaw();if(!raw||raw!==recorded){lock();return}
 const blob=new Blob([raw],{type:'application/json'}),url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='Clue-'+today()+'.clue';document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);message('Sauvegarde chiffrée préparée.');
}
app.addEventListener('click',async ev=>{
 const b=ev.target.closest('[data-action]');if(!b)return;
 const a=b.dataset.action,v=b.dataset.value,id=b.dataset.id,session=epoch;
 if(a==='lock'){lock();return}if(busy)return;
 if(a==='import'&&!key){fileInput.click();return}
 if(a==='reset'&&!key){
  if(confirm('Effacer définitivement le coffre de cet appareil ? Sans sauvegarde chiffrée et sa phrase secrète, il sera impossible de récupérer les indices.')){
   if(confirm('Confirmer la suppression de toutes les données locales de Clue ?')){try{localStorage.removeItem(STORE);lock()}catch{fail('Impossible d’effacer le coffre.')}}
  }return;
 }
 if(!key)return;
 try{
  if(a==='nav'){if(v==='list'){filter='all';category='all';query=''}goto(v)}
  else if(a==='level'||a==='favorites'){filter=a==='favorites'?'fav':v;category='all';query='';goto('list')}
  else if(a==='filter'){filter=v;document.querySelectorAll('[data-action="filter"]').forEach(x=>x.classList.toggle('selected',x.dataset.value===v));document.querySelector('#results').innerHTML=listResults()}
  else if(a==='new'){activeId=null;goto('editor')}
  else if(a==='backList'){activeId=null;goto('list')}
  else if(a==='detail'){activeId=id;goto('detail')}
  else if(a==='edit'){goto('editor')}
  else if(a==='change'){goto('change')}
  else if(a==='export'){exportBackup()}
  else if(a==='toggleFav'||a==='delete'){
   if(a==='delete'&&!confirm('Supprimer définitivement cet indice ?'))return;
   setBusy(true);const entries=a==='delete'?vault.entries.filter(x=>x.id!==activeId):vault.entries.map(x=>x.id===activeId?{...x,favorite:!x.favorite}:x);
   await persist({...vault,entries});if(epoch!==session)return;
   if(a==='delete'){activeId=null;goto('list');message('Indice supprimé.')}else goto('detail');
  }
 }catch(e){if(session===epoch)fail(e.message||'Opération impossible.')}finally{if(session===epoch)setBusy(false)}
});
app.addEventListener('input',ev=>{if(ev.target.id==='search'&&key){query=ev.target.value;document.querySelector('#results').innerHTML=listResults()}});
app.addEventListener('change',ev=>{if(ev.target.id==='categoryFilter'&&key){category=ev.target.value;document.querySelector('#results').innerHTML=listResults()}});
fileInput.addEventListener('change',async()=>{
 const file=fileInput.files?.[0];fileInput.value='';if(!file||key||busy)return;
 const session=epoch;
 try{if(file.size>MAX_SIZE+1024)throw Error('Sauvegarde trop volumineuse.');const raw=await file.text();const envelope=parseEnvelope(raw);if(session!==epoch||key)return;if(storageRaw()!==null)throw Error('Un coffre existe déjà.');if(!confirm('Restaurer cette sauvegarde chiffrée ? La phrase secrète sera demandée ensuite.'))return;localStorage.setItem(STORE,JSON.stringify(envelope));lock();message('Sauvegarde restaurée. Déverrouille ton coffre.')}catch(e){fail(e.message||'Sauvegarde invalide.')}
});
['pointerdown','keydown','input','touchstart','scroll'].forEach(ev=>document.addEventListener(ev,touch,{passive:true}));
document.addEventListener('visibilitychange',()=>{if(document.hidden){lock()}});
window.addEventListener('pagehide',lock);
window.addEventListener('storage',e=>{if(e.key===STORE||e.key===null)lock()});
renderLocked();
if('serviceWorker' in navigator&&window.isSecureContext)navigator.serviceWorker.register('./sw.js').catch(()=>{});

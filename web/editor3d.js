// ===== DLS27 Studio: 3D/2D model browser =====
let modelItems=[], viewer3d=null, curModel=null, curModelItem=null, assetCounts={};

async function indexModels(){
  modelItems=[];assetCounts={};
  // STH star heads (513) — head models/textures stored at APK level
  for(let i=0;i<zipEnts.length;i++){
    const e=zipEnts[i];
    if(ext(e.name)==='.sth')
      modelItems.push({kind:'STH',path:e.name,source:e.name,apkIndex:i,_sth:true});
  }
  for(let i=0;i<zipEnts.length;i++){
    const e=zipEnts[i];
    if(ext(e.name)==='.pak'){
      const data=await pakData(i);
      await indexModelsPak(data,i,e.name,null,0);
    }
  }
  modelItems.sort((a,b)=>a.path<b.path?-1:1);
  return modelItems;
}
async function indexModelsPak(data,apkIndex,src,nested,depth){
  const entries=parsePak(data);if(!entries)return;
  for(const e of entries){
    const x=ext(e.path);
    assetCounts[x]=(assetCounts[x]||0)+1;
    if(x==='.pak'&&depth<6){
      const inner=await pakExtract(data,e);
      if(inner.length>16&&inner[1]===75)
        await indexModelsPak(inner,apkIndex,src,{off:e.off,size:e.size,zip:e.zip,zsize:e.zsize},depth+1);
      continue;
    }
    if(x==='.ftm'||x==='.crm')
      modelItems.push({kind:x.slice(1).toUpperCase(),path:e.path,source:src,apkIndex,
        inPak:true,nested,off:e.off,size:e.size,zip:e.zip,zsize:e.zsize});
  }
}
// find texture canvas for a material: same folder, <mat>_bc.ftc / <mat>.ftc / <mat>_bc.png
async function findTexture(modelItem,material,textureName){
  const folder=modelItem.path.slice(0,modelItem.path.lastIndexOf('/')+1);
  const texBase=(textureName||'').replace(/\.(png|jpg|webp)$/i,'');
  const bases=[];
  const add=b=>{if(b&&!bases.includes(b))bases.push(b);};
  add(texBase);add(texBase.replace(/_\d+$/,''));
  add(material);add((material||'').replace(/_m$/,''));
  // known material families
  const m=(material||'').toLowerCase();
  if(m.startsWith('skin')||m.startsWith('hands')||m.includes('limb'))add('skin_bc');
  if(m.startsWith('boots'))add('boots');
  if(m.startsWith('gloves'))add('gloves');
  if(m.includes('tracksuit'))add('player_tracksuit_bc');
  if(m.startsWith('legs')||m.startsWith('body_socks')||m.includes('socks'))add('skin_bc');
  const paths=[];
  for(const b of bases){
    paths.push(folder+b+'.ftc',folder+b+'_bc.ftc');
  }
  let it=null;
  for(const p of paths){
    it=items.find(x=>x.path===p&&x.source===modelItem.source)||items.find(x=>x.path===p);
    if(it)break;
  }
  if(!it){
    // global exact basename match (same pak first)
    for(const b of bases){
      const names=[b+'.ftc',b+'_bc.ftc'];
      it=items.find(x=>x.source===modelItem.source&&names.includes(x.path.split('/').pop()))||
         items.find(x=>names.includes(x.path.split('/').pop()));
      if(it)break;
    }
  }
  if(!it)return null;
  try{
    if(it.kind==='FTC')return (await decodeFtc(it)).canvas;
    const url=await imageUrl(it);
    const bmp=await createImageBitmap(await (await fetch(url)).blob());
    const cv=makeCanvas(bmp.width,bmp.height);
    cv.getContext('2d').drawImage(bmp,0,0);return cv;
  }catch(e){return null;}
}
const textureCache=new Map();
async function loadModel(it){
  const raw=it._raw||await rawBytes(it);
  const model=it.kind==='CRM'?parseCRM(raw):parseFTM(raw);
  model.name=it.path.split('/').pop().replace(/\.[^.]+$/,'');
  const jobs=new Map();
  for(const mesh of model.meshes){
    const key=it.source+'|'+mesh.material+'|'+mesh.textureName;
    if(!jobs.has(key)){
      jobs.set(key,textureCache.has(key)?Promise.resolve(textureCache.get(key))
        :findTexture(it,mesh.material,mesh.textureName)
          .then(cv=>{textureCache.set(key,cv);return cv;}));
    }
    mesh._texJob=jobs.get(key);
  }
  await Promise.all([...jobs.values()]);
  for(const mesh of model.meshes){
    mesh.textureCanvas=await mesh._texJob;delete mesh._texJob;
  }
  return model;
}
function modelStats(model){
  let verts=0,tris=0;
  model.meshes.forEach(m=>{verts+=m.positions.length/3;tris+=m.indices.length/3;});
  return{verts,tris,meshes:model.meshes.length,bones:model.bones?model.bones.length:0};
}

// ---- model thumbnails: render each model offscreen, cache as image ----
const thumbCache=new Map();let thumbViewer=null,thumbQueue=[],thumbBusy=false,thumbGen=0;
async function renderThumb(it){
  const key=it.source+'|'+it.path;
  if(it._sth){
    const face=items.find(x=>x.kind==='STH-FTC'&&x.source===it.source);
    if(face){
      const cv=(await decodeFtc(face)).canvas;
      const url=cv.toDataURL('image/jpeg',0.8);
      thumbCache.set(key,url);return url;
    }
    throw new Error('no face');
  }
  if(thumbCache.has(key))return thumbCache.get(key);
  if(!thumbViewer){
    const c=document.createElement('canvas');
    c.width=260;c.height=200;
    c.style.cssText='position:fixed;left:-9999px;top:0;width:260px;height:200px';
    document.body.appendChild(c);
    thumbViewer=new ModelViewer(c);
    thumbViewer.skeleton=false;thumbViewer.yaw=0.7;thumbViewer.pitch=0.32;
  }
  const model=await loadModel(it);
  if(model.meshes.length>60)model.meshes=model.meshes.slice(0,60);
  thumbViewer.setModel(model);
  thumbViewer.draw();
  const url=thumbViewer.canvas.toDataURL('image/jpeg',0.72);
  thumbCache.set(key,url);
  return url;
}
function queueThumb(it,img){
  const key=it.source+'|'+it.path;
  if(thumbCache.has(key)){img.src=thumbCache.get(key);img.classList.remove('loading');return;}
  thumbQueue.push({it,img,gen:thumbGen});
  pumpThumbs();
}
async function pumpThumbs(){
  if(thumbBusy)return;thumbBusy=true;
  while(thumbQueue.length){
    const{it,img,gen}=thumbQueue.shift();
    if(!img.isConnected||gen!==thumbGen)continue;
    if(document.hidden){await new Promise(r=>setTimeout(r,300));thumbQueue.unshift({it,img,gen});continue;}
    try{
      img.src=await renderThumb(it);
      img.classList.remove('loading');
    }catch(e){img.alt='🧊';}
    await new Promise(r=>setTimeout(r,16));
  }
  thumbBusy=false;
}

function init3DUI(){
  const style=document.createElement('style');
  style.textContent=`
  #tabs{display:none;gap:10px;justify-content:center;margin:10px auto}
  .tab{background:var(--card2);border:1px solid var(--line);color:var(--tx);border-radius:12px;
    padding:10px 26px;cursor:pointer;font-size:16px;font-weight:700}
  .tab.on{background:var(--acc);color:#04231d;border-color:var(--acc)}
  #modelgrid{display:none;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px;
    max-width:1240px;margin:0 auto;padding:0 16px 10px}
  .mcell{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;cursor:pointer;text-align:center}
  .mcell:hover{border-color:var(--acc)}
  .mcell .cube{font-size:44px}
  .mthumb{width:100%;height:150px;object-fit:contain;border-radius:10px;background:#0d1119;display:block}
  .mthumb.loading{display:flex;align-items:center;justify-content:center;color:var(--mut);font-size:26px}
  .mcell .mname{direction:ltr;font-size:12px;color:var(--mut);word-break:break-all;line-height:1.6}
  .mcell b{color:var(--acc2)}
  #modal3d{display:none;position:fixed;inset:0;background:#05070bd9;z-index:11;align-items:center;justify-content:center;padding:14px}
  #mbox3d{background:var(--card);border:1px solid var(--line);border-radius:18px;max-width:1060px;width:100%;
    max-height:94vh;overflow:auto;padding:16px;text-align:center}
  #glcanvas{width:100%;height:56vh;border-radius:12px;touch-action:none;cursor:grab;background:#0d1119}
  #glcanvas:active{cursor:grabbing}
  .ctlrow{display:flex;gap:8px;flex-wrap:wrap;justify-content:center;align-items:center;margin:12px 0}
  .ctlrow select{background:var(--card2);color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:8px 10px}
  .tgl{background:var(--card2);border:1px solid var(--line);color:var(--tx);border-radius:999px;padding:8px 16px;cursor:pointer}
  .tgl.on{background:var(--acc);color:#04231d;font-weight:700}
  #modelinfo{color:var(--mut);direction:ltr;font-size:13px;line-height:1.8;word-break:break-all}
  #bonelist{display:none;text-align:left;direction:ltr;font-size:12px;color:var(--mut);
    max-height:180px;overflow:auto;background:#0d1119;border-radius:10px;padding:10px 16px;line-height:1.9}`;
  document.head.appendChild(style);
  const tabs=document.createElement('div');tabs.id='tabs';
  tabs.innerHTML='<button class="tab on" id="tabimg">🖼️ الصور</button>'+
    '<button class="tab" id="tab3d">🧊 المجسمات 3D</button>';
  $('stats').before(tabs);
  const extBtn=document.createElement('button');
  extBtn.className='tab';extBtn.textContent='➕ حزم سيرفر .pak / مجسمات';
  extBtn.title='أضف ملفات .pak من السيرفر أو .ftm/.crm لفك كل مجسماتها';
  tabs.appendChild(extBtn);
  const extInput=document.createElement('input');
  extInput.type='file';extInput.multiple=true;extInput.accept='.pak,.ftm,.crm';
  extInput.style.display='none';document.body.appendChild(extInput);
  extBtn.onclick=()=>extInput.click();
  extInput.onchange=async()=>{
    let added=0;
    for(const file of extInput.files){
      const buf=new Uint8Array(await file.arrayBuffer());
      const x=ext(file.name);
      if(x==='.ftm'||x==='.crm'){
        modelItems.push({kind:x.slice(1).toUpperCase(),path:file.name,
          source:'ملف خارجي',_raw:buf});added++;
      }else if(x==='.pak'){
        const before=modelItems.length;
        await collectExternalPak(buf,file.name,0);
        added+=modelItems.length-before;
      }
    }
    setStatus('أضفنا '+added+' مجسم من الحزم الخارجية. المجموع '+modelItems.length+' مجسم.');
    if($('tab3d').classList.contains('on'))renderModels();
    else $('tab3d').click();
  };
  async function collectExternalPak(data,src,depth){
    const entries=parsePak(data);if(!entries)return;
    for(const e of entries){
      const x=ext(e.path);
      if(x==='.pak'&&depth<6){
        const inner=await pakExtract(data,e);
        if(inner.length>16&&inner[1]===75)
          await collectExternalPak(inner,src+'/'+e.path,depth+1);
        continue;
      }
      if(x==='.ftm'||x==='.crm'){
        const raw=await pakExtract(data,e);
        modelItems.push({kind:x.slice(1).toUpperCase(),path:e.path,source:src,_raw:raw});
      }
    }
  }
  const grid=document.createElement('div');grid.id='modelgrid';
  $('grid').after(grid);
  const modal=document.createElement('div');modal.id='modal3d';
  modal.innerHTML=`<div id="mbox3d">
    <canvas id="glcanvas"></canvas>
    <div id="modelinfo"></div>
    <div class="ctlrow">
      <button class="tgl on" id="tgltex">الخامات</button>
      <button class="tgl" id="tglwire">Wireframe</button>
      <button class="tgl on" id="tglbones">العظام</button>
      <button class="tgl" id="tglspin">تدوير تلقائي</button>
      <button class="tgl" id="btnbones">قائمة العظام</button>
    </div>
    <div id="bonelist"></div>
    <div class="ctlrow">
      <span>صيغة الخامة:</span>
      <select id="texfmt"><option value="png">PNG</option><option value="jpg">JPG</option>
      <option value="webp">WEBP</option><option value="bmp">BMP</option></select>
      <button class="btn" id="expglb">تنزيل GLB (بعظام وخامات)</button>
      <button class="btn ghost" id="expobj">OBJ + خامات ZIP</button>
      <button class="btn ghost" id="expstl">STL</button>
      <button class="btn ghost" id="expply">PLY</button>
      <button class="btn ghost" id="exporig">الأصلي</button>
      <button class="btn ghost" id="close3d">إغلاق</button>
    </div>
    <div class="ctlrow" id="texrow"></div>
  </div>`;
  document.body.appendChild(modal);
  let modelsLoaded=false;
  $('tabimg').onclick=()=>{
    $('tabimg').classList.add('on');$('tab3d').classList.remove('on');
    $('grid').style.display='grid';$('modelgrid').style.display='none';
    $('more').style.display=shown<filtered.length?'block':'none';
  };
  $('tab3d').onclick=async()=>{
    $('tab3d').classList.add('on');$('tabimg').classList.remove('on');
    $('grid').style.display='none';$('more').style.display='none';
    $('modelgrid').style.display='grid';
    if(!modelsLoaded){
      setStatus('جاري فهرسة المجسمات…');
      await indexModels();modelsLoaded=true;
      const bySrc={};
      modelItems.forEach(it=>{const k=it.source.split('/').pop();bySrc[k]=(bySrc[k]||0)+1;});
      const ac=Object.entries(assetCounts).sort((a,b)=>b[1]-a[1])
        .map(([k,v])=>k+' '+v).join(' • ');
      setStatus('فكّينا كل شي: '+modelItems.length+' مجسم (FTM/CRM + رؤوس STH) من كل الحزم بما فيها حزم السيرفر droicer. كل الأصول: '+ac);
      renderModels();
    }
  };
  $('q').addEventListener('input',()=>{
    if($('tab3d').classList.contains('on'))renderModels();
  });
  function renderModels(){
    thumbGen++;thumbQueue=[];
    const q=$('q').value.trim().toLowerCase();
    const list=modelItems.filter(it=>!q||it.path.toLowerCase().includes(q));
    const grid=$('modelgrid');grid.innerHTML='';
    const frag=document.createDocumentFragment();
    const observer=new IntersectionObserver(entries=>{
      for(const en of entries){
        if(en.isIntersecting){
          observer.unobserve(en.target);
          queueThumb(en.target._item,en.target.querySelector('img'));
        }
      }
    },{rootMargin:'300px'});
    for(const it of list.slice(0,600)){
      const cell=document.createElement('div');cell.className='mcell';
      cell.innerHTML='<img class="mthumb loading" alt="⏳"><div class="mname"><b>'+it.kind+'</b> '+
        it.path.split('/').pop()+'<br>'+it.path+'</div>';
      cell._item=it;
      cell.onclick=()=>{
        if(it._sth){
          $('tabimg').click();
          $('q').value=it.path.split('/').pop();
          $('q').dispatchEvent(new Event('input'));
        }else openModel(it);
      };
      frag.appendChild(cell);
      observer.observe(cell);
    }
    grid.appendChild(frag);
    if(list.length>600)setStatus('يعرض أول 600 من '+list.length+' — ابحث لتضييق النتائج');
  }
  async function openModel(it){
    curModelItem=it;
    modal.style.display='flex';
    $('modelinfo').textContent='جاري تحميل المجسم…';
    $('bonelist').style.display='none';
    try{
      curModel=await loadModel(it);
      if(!viewer3d)viewer3d=new ModelViewer($('glcanvas'));
      viewer3d.setModel(curModel);
      const s=modelStats(curModel);
      $('modelinfo').textContent=it.kind+' • '+it.path+' • '+s.meshes+' mesh • '+
        s.verts.toLocaleString()+' verts • '+s.tris.toLocaleString()+' tris • '+s.bones+' bones';
      $('bonelist').innerHTML=(curModel.bones||[]).map((b,i)=>
        i+': '+b.name+' ← parent '+(b.parent>=0?curModel.bones[b.parent].name:'-')).join('<br>')||'بدون عظام';
      // texture download buttons
      const texrow=$('texrow');texrow.innerHTML='';
      curModel.meshes.forEach((mesh,mi)=>{
        if(!mesh.textureCanvas)return;
        const b=document.createElement('button');b.className='btn ghost';
        b.textContent='خامة '+(mesh.material||mi);
        b.onclick=async()=>{
          const fmt=$('texfmt').value;
          const bytes=await textureBytes(mesh,fmt);
          if(bytes)downloadBlob(new Blob([bytes]),(mesh.material||'texture')+'.'+fmt);
        };
        texrow.appendChild(b);
      });
    }catch(e){$('modelinfo').textContent='تعذّر تحميل المجسم: '+e.message;}
  }
  const tgl=(id,fn)=>{$(id).onclick=()=>{const on=$(id).classList.toggle('on');fn(on);viewer3d&&viewer3d.draw();};};
  tgl('tgltex',on=>viewer3d&&(viewer3d.textured=on));
  tgl('tglwire',on=>viewer3d&&(viewer3d.wire=on));
  tgl('tglbones',on=>viewer3d&&(viewer3d.skeleton=on));
  tgl('tglspin',on=>{if(viewer3d){viewer3d.spin=on;viewer3d.draw();}});
  $('btnbones').onclick=()=>{
    const el=$('bonelist');
    el.style.display=el.style.display==='block'?'none':'block';};
  $('close3d').onclick=()=>{modal.style.display='none';if(viewer3d)viewer3d.spin=false;};
  modal.onclick=e=>{if(e.target.id==='modal3d')$('close3d').onclick();};
  $('expglb').onclick=async()=>{
    if(!curModel)return;
    downloadBlob(await exportGLB(curModel,$('texfmt').value),curModel.name+'.glb');};
  $('expobj').onclick=async()=>{
    if(!curModel)return;
    const{obj,mtl}=exportOBJ(curModel);
    const files=[{name:'model.obj',data:new TextEncoder().encode(obj)},
                 {name:'model.mtl',data:new TextEncoder().encode(mtl)}];
    for(const mesh of curModel.meshes){
      if(mesh.textureCanvas){
        const bytes=await textureBytes(mesh,'png');
        if(bytes)files.push({name:'textures/'+(mesh.material||'texture').replace(/[^\w.-]/g,'_')+'.png',data:bytes});
      }
    }
    if(curModel.bones&&curModel.bones.length)
      files.push({name:'bones.json',data:new TextEncoder().encode(
        JSON.stringify(curModel.bones.map(b=>({name:b.name,parent:b.parent,pos:b.pos})),null,2))});
    downloadBlob(zipStore(files),curModel.name+'-obj.zip');
  };
  $('expstl').onclick=()=>curModel&&downloadBlob(
    new Blob([exportSTL(curModel)]),curModel.name+'.stl');
  $('expply').onclick=()=>curModel&&downloadBlob(
    new Blob([exportPLY(curModel)],{type:'text/plain'}),curModel.name+'.ply');
  $('exporig').onclick=async()=>{
    if(!curModelItem)return;
    downloadBlob(new Blob([await rawBytes(curModelItem)]),
      curModelItem.path.split('/').pop());};
  // show tabs after apk load
  const obs=new MutationObserver(()=>{if(items.length)$('tabs').style.display='flex';});
  obs.observe($('stats'),{childList:true});
}
init3DUI();

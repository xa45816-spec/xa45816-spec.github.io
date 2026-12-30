// ===== DLS27 Studio 3D: WebGL viewer + exporters =====
// Model object: {name, meshes:[{name,positions:Float32Array,normals,uvs,indices:Uint32Array,
//   material, textureCanvas, joints:Uint16Array(4/vert), weights:Float32Array(4/vert)}],
//   bones:[{name,parent,bindMatrix:Float32Array(16),pos:[x,y,z]}]}
function mat4Identity(){return new Float32Array([1,0,0,0,0,1,0,0,0,0,1,0,0,0,0,1]);}
function mat4Mul(a,b){const o=new Float32Array(16);
  for(let c=0;c<4;c++)for(let r=0;r<4;r++){let s=0;for(let k=0;k<4;k++)s+=a[k*4+r]*b[c*4+k];o[c*4+r]=s;}return o;}
function mat4Perspective(fov,asp,n,f){const t=1/Math.tan(fov/2),o=new Float32Array(16);
  o[0]=t/asp;o[5]=t;o[10]=(f+n)/(n-f);o[11]=-1;o[14]=2*f*n/(n-f);return o;}
function mat4LookAt(e,c,up){
  let z=[e[0]-c[0],e[1]-c[1],e[2]-c[2]];const zl=Math.hypot(...z);z=z.map(v=>v/zl);
  let x=[up[1]*z[2]-up[2]*z[1],up[2]*z[0]-up[0]*z[2],up[0]*z[1]-up[1]*z[0]];
  const xl=Math.hypot(...x)||1;x=x.map(v=>v/xl);
  const y=[z[1]*x[2]-z[2]*x[1],z[2]*x[0]-z[0]*x[2],z[0]*x[1]-z[1]*x[0]];
  return new Float32Array([x[0],y[0],z[0],0,x[1],y[1],z[1],0,x[2],y[2],z[2],0,
    -(x[0]*e[0]+x[1]*e[1]+x[2]*e[2]),-(y[0]*e[0]+y[1]*e[1]+y[2]*e[2]),-(z[0]*e[0]+z[1]*e[1]+z[2]*e[2]),1]);
}

class ModelViewer{
  constructor(canvas){
    this.canvas=canvas;
    this.gl=canvas.getContext('webgl2',{antialias:true,alpha:true,preserveDrawingBuffer:true});
    if(!this.gl)throw new Error('WebGL2 غير مدعوم في هذا المتصفح');
    this.yaw=0.6;this.pitch=0.35;this.dist=4;this.center=[0,0,0];this.radius=1;
    this.wire=false;this.skeleton=true;this.textured=true;this.spin=false;
    this.meshes=[];this.boneLines=null;
    this.initGL();this.bindControls();
  }
  initGL(){
    const gl=this.gl;
    const vs=`#version 300 es
      layout(location=0) in vec3 pos; layout(location=1) in vec3 norm; layout(location=2) in vec2 uv;
      uniform mat4 mvp; uniform mat4 model;
      out vec3 vNorm; out vec2 vUv; out vec3 vPos;
      void main(){vNorm=normalize(mat3(model)*norm);vUv=uv;vPos=pos;
        gl_Position=mvp*vec4(pos,1.0);gl_PointSize=9.0;}`;
    const fs=`#version 300 es
      precision highp float;
      in vec3 vNorm; in vec2 vUv; in vec3 vPos;
      uniform sampler2D tex; uniform int useTex; uniform vec3 baseColor; uniform int flat_;
      out vec4 color;
      void main(){
        if(flat_==1){color=vec4(baseColor,1.0);return;}
        vec3 n=normalize(vNorm);
        if(!gl_FrontFacing)n=-n;
        vec3 l=normalize(vec3(0.5,0.8,0.6));
        float diff=max(dot(n,l),0.0)*0.75+0.35;
        vec4 t=useTex==1?texture(tex,vUv):vec4(baseColor,1.0);
        if(t.a<0.03)discard;
        color=vec4(t.rgb*diff,t.a);
      }`;
    const compile=(type,src)=>{const s=gl.createShader(type);gl.shaderSource(s,src);gl.compileShader(s);
      if(!gl.getShaderParameter(s,gl.COMPILE_STATUS))throw new Error(gl.getShaderInfoLog(s));return s;};
    const prog=gl.createProgram();
    gl.attachShader(prog,compile(gl.VERTEX_SHADER,vs));
    gl.attachShader(prog,compile(gl.FRAGMENT_SHADER,fs));
    gl.linkProgram(prog);this.prog=prog;
    this.u={};
    for(const n of['mvp','model','tex','useTex','baseColor','flat_'])
      this.u[n]=gl.getUniformLocation(prog,n);
  }
  bindControls(){
    const c=this.canvas;let drag=null;
    c.addEventListener('pointerdown',e=>{drag={x:e.clientX,y:e.clientY};c.setPointerCapture(e.pointerId);});
    c.addEventListener('pointermove',e=>{
      if(!drag)return;
      this.yaw+=(e.clientX-drag.x)*0.008;
      this.pitch=Math.max(-1.5,Math.min(1.5,this.pitch+(e.clientY-drag.y)*0.008));
      drag={x:e.clientX,y:e.clientY};this.draw();
    });
    c.addEventListener('pointerup',()=>drag=null);
    c.addEventListener('wheel',e=>{e.preventDefault();
      this.dist=Math.max(0.2,Math.min(60,this.dist*(e.deltaY>0?1.12:0.89)));this.draw();},{passive:false});
    let pinch=0;
    c.addEventListener('touchmove',e=>{
      if(e.touches.length===2){
        const d=Math.hypot(e.touches[0].clientX-e.touches[1].clientX,
                           e.touches[0].clientY-e.touches[1].clientY);
        if(pinch)this.dist=Math.max(0.2,Math.min(60,this.dist*pinch/d));
        pinch=d;this.draw();
      }
    },{passive:true});
    c.addEventListener('touchend',()=>pinch=0);
  }
  setModel(model){
    const gl=this.gl;this.model=model;
    for(const m of this.meshes){gl.deleteVertexArray(m.vao);}
    this.meshes=[];
    // bounds
    let mn=[1e9,1e9,1e9],mx=[-1e9,-1e9,-1e9];
    const seenPos=new Set();
    for(const mesh of model.meshes){
      if(seenPos.has(mesh.positions))continue;seenPos.add(mesh.positions);
      const p=mesh.positions;
      for(let i=0;i<p.length;i+=3)for(let a=0;a<3;a++){
        mn[a]=Math.min(mn[a],p[i+a]);mx[a]=Math.max(mx[a],p[i+a]);}
    }
    this.center=mn.map((v,i)=>(v+mx[i])/2);
    this.radius=Math.max(0.001,Math.hypot(mx[0]-mn[0],mx[1]-mn[1],mx[2]-mn[2])/2);
    this.dist=this.radius*3.2;
    const colors=[[0.75,0.78,0.85],[0.4,0.8,0.6],[0.9,0.6,0.35],[0.45,0.65,0.95],[0.85,0.45,0.6]];
    const bufCache=new Map();
    model.meshes.forEach((mesh,mi)=>{
      const vao=gl.createVertexArray();gl.bindVertexArray(vao);
      const buf=(loc,data,size)=>{
        let b=bufCache.get(data);
        if(!b){b=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,b);
          gl.bufferData(gl.ARRAY_BUFFER,data,gl.STATIC_DRAW);bufCache.set(data,b);}
        else gl.bindBuffer(gl.ARRAY_BUFFER,b);
        gl.enableVertexAttribArray(loc);gl.vertexAttribPointer(loc,size,gl.FLOAT,false,0,0);
      };
      buf(0,mesh.positions,3);
      buf(1,mesh.normals&&mesh.normals.length?mesh.normals:new Float32Array(mesh.positions.length).fill(0.5),3);
      buf(2,mesh.uvs&&mesh.uvs.length?mesh.uvs:new Float32Array(mesh.positions.length/3*2),2);
      const ib=gl.createBuffer();gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,ib);
      gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,mesh.indices,gl.STATIC_DRAW);
      let tex=null;
      if(mesh.textureCanvas&&this._texCache&&this._texCache.has(mesh.textureCanvas)){
        tex=this._texCache.get(mesh.textureCanvas);
      }else if(mesh.textureCanvas){
        tex=gl.createTexture();gl.bindTexture(gl.TEXTURE_2D,tex);
        gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL,false);
        gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,mesh.textureCanvas);
        gl.generateMipmap(gl.TEXTURE_2D);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_S,gl.REPEAT);
        gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_WRAP_T,gl.REPEAT);
        if(!this._texCache)this._texCache=new Map();
        this._texCache.set(mesh.textureCanvas,tex);
      }
      this.meshes.push({vao,count:mesh.indices.length,tex,color:colors[mi%colors.length]});
    });
    // skeleton lines
    this.boneLines=null;
    if(model.bones&&model.bones.length){
      const pts=[];
      model.bones.forEach(b=>{
        if(b.parent>=0&&model.bones[b.parent]){
          pts.push(...model.bones[b.parent].pos,...b.pos);
        }
      });
      if(pts.length){
        const vao=gl.createVertexArray();gl.bindVertexArray(vao);
        const b=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,b);
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(pts),gl.STATIC_DRAW);
        gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,3,gl.FLOAT,false,0,0);
        const nb=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,nb);
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(pts.length),gl.STATIC_DRAW);
        gl.enableVertexAttribArray(1);gl.vertexAttribPointer(1,3,gl.FLOAT,false,0,0);
        const ub=gl.createBuffer();gl.bindBuffer(gl.ARRAY_BUFFER,ub);
        gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(pts.length/3*2),gl.STATIC_DRAW);
        gl.enableVertexAttribArray(2);gl.vertexAttribPointer(2,2,gl.FLOAT,false,0,0);
        this.boneLines={vao,count:pts.length/3};
      }
    }
    this.draw();
  }
  draw(){
    const gl=this.gl,c=this.canvas;
    const dpr=Math.min(2,window.devicePixelRatio||1);
    const w=c.clientWidth*dpr,h=c.clientHeight*dpr;
    if(c.width!==w||c.height!==h){c.width=w;c.height=h;}
    gl.viewport(0,0,c.width,c.height);
    gl.clearColor(0.05,0.07,0.10,1);
    gl.clear(gl.COLOR_BUFFER_BIT|gl.DEPTH_BUFFER_BIT);
    gl.enable(gl.DEPTH_TEST);gl.disable(gl.CULL_FACE);
    gl.useProgram(this.prog);
    const eye=[
      this.center[0]+this.dist*Math.cos(this.pitch)*Math.sin(this.yaw),
      this.center[1]+this.dist*Math.sin(this.pitch),
      this.center[2]+this.dist*Math.cos(this.pitch)*Math.cos(this.yaw)];
    const view=mat4LookAt(eye,this.center,[0,1,0]);
    const proj=mat4Perspective(0.9,c.width/c.height,this.radius/100,this.radius*100+100);
    const mvp=mat4Mul(proj,view);
    gl.uniformMatrix4fv(this.u.mvp,false,mvp);
    gl.uniformMatrix4fv(this.u.model,false,mat4Identity());
    gl.uniform1i(this.u.flat_,0);
    for(const m of this.meshes){
      gl.bindVertexArray(m.vao);
      const useTex=this.textured&&m.tex;
      gl.uniform1i(this.u.useTex,useTex?1:0);
      gl.uniform3fv(this.u.baseColor,m.color);
      if(useTex){gl.activeTexture(gl.TEXTURE0);gl.bindTexture(gl.TEXTURE_2D,m.tex);
        gl.uniform1i(this.u.tex,0);}
      gl.drawElements(this.wire?gl.LINES:gl.TRIANGLES,m.count,gl.UNSIGNED_INT,0);
    }
    if(this.skeleton&&this.boneLines){
      gl.uniform1i(this.u.flat_,1);
      gl.uniform3fv(this.u.baseColor,[1,0.75,0.15]);
      gl.disable(gl.DEPTH_TEST);
      gl.bindVertexArray(this.boneLines.vao);
      gl.drawArrays(gl.LINES,0,this.boneLines.count);
      gl.uniform3fv(this.u.baseColor,[1,0.3,0.3]);
      gl.drawArrays(gl.POINTS,0,this.boneLines.count);
      gl.enable(gl.DEPTH_TEST);
    }
    if(this.spin){this.yaw+=0.01;requestAnimationFrame(()=>this.draw());}
  }
}

// ---------- exporters ----------
function downloadBlob(blob,name){
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),4000);
}
async function textureBytes(mesh,format){
  if(!mesh.textureCanvas)return null;
  const type={png:'image/png',jpg:'image/jpeg',webp:'image/webp',bmp:'image/bmp'}[format]||'image/png';
  if(format==='bmp')return encodeBmp(mesh.textureCanvas);
  return canvasBytes(mesh.textureCanvas,type,0.95);
}
function exportOBJ(model){
  let out='# DLS27 Studio\nmtllib model.mtl\n',mtl='';
  const vertOff=new Map();let vCount=0;
  model.meshes.forEach((mesh,mi)=>{
    const mat=(mesh.material||('mat'+mi)).replace(/[^\w.-]/g,'_');
    out+='o '+(mesh.name||('mesh'+mi)).replace(/\s+/g,'_')+'\nusemtl '+mat+'\n';
    const p=mesh.positions;
    if(!vertOff.has(p)){
      vertOff.set(p,vCount+1);
      for(let i=0;i<p.length;i+=3)out+='v '+p[i]+' '+p[i+1]+' '+p[i+2]+'\n';
      if(mesh.uvs)for(let i=0;i<mesh.uvs.length;i+=2)out+='vt '+mesh.uvs[i]+' '+(1-mesh.uvs[i+1])+'\n';
      if(mesh.normals)for(let i=0;i<mesh.normals.length;i+=3)
        out+='vn '+mesh.normals[i]+' '+mesh.normals[i+1]+' '+mesh.normals[i+2]+'\n';
      vCount+=p.length/3;
    }
    const vOff=vertOff.get(p);
    const idx=mesh.indices,hasUv=!!mesh.uvs,hasN=!!mesh.normals;
    for(let i=0;i<idx.length;i+=3){
      out+='f '+[0,1,2].map(k=>{const v=idx[i+k]+vOff;
        return v+(hasUv||hasN?'/'+(hasUv?v:'')+(hasN?'/'+v:''):'');}).join(' ')+'\n';
    }
    mtl+='newmtl '+mat+'\nKd 1 1 1\n';
    if(mesh.textureCanvas)mtl+='map_Kd textures/'+mat+'.png\n';
    mtl+='\n';
  });
  if(model.bones&&model.bones.length){
    out+='# bones: '+model.bones.map((b,i)=>i+':'+b.name+' parent='+b.parent).join(', ')+'\n';
  }
  return{obj:out,mtl};
}
function exportSTL(model){
  let tris=0;model.meshes.forEach(m=>tris+=m.indices.length/3);
  const buf=new ArrayBuffer(84+tris*50),v=new DataView(buf);
  v.setUint32(80,tris,true);let off=84;
  for(const mesh of model.meshes){
    const p=mesh.positions,idx=mesh.indices;
    for(let i=0;i<idx.length;i+=3){
      const a=idx[i]*3,b=idx[i+1]*3,c=idx[i+2]*3;
      const ux=p[b]-p[a],uy=p[b+1]-p[a+1],uz=p[b+2]-p[a+2];
      const vx=p[c]-p[a],vy=p[c+1]-p[a+1],vz=p[c+2]-p[a+2];
      let nx=uy*vz-uz*vy,ny=uz*vx-ux*vz,nz=ux*vy-uy*vx;
      const l=Math.hypot(nx,ny,nz)||1;nx/=l;ny/=l;nz/=l;
      [nx,ny,nz,p[a],p[a+1],p[a+2],p[b],p[b+1],p[b+2],p[c],p[c+1],p[c+2]]
        .forEach(f=>{v.setFloat32(off,f,true);off+=4;});
      off+=2;
    }
  }
  return new Uint8Array(buf);
}
function exportPLY(model){
  let verts=0,faces=0;const seenP=new Set();
  model.meshes.forEach(m=>{if(!seenP.has(m.positions)){seenP.add(m.positions);verts+=m.positions.length/3;}faces+=m.indices.length/3;});
  let out='ply\nformat ascii 1.0\nelement vertex '+verts+
    '\nproperty float x\nproperty float y\nproperty float z\n'+
    'property float nx\nproperty float ny\nproperty float nz\n'+
    'property float u\nproperty float v\n'+
    'element face '+faces+'\nproperty list uchar int vertex_indices\nend_header\n';
  const vertOff=new Map();let vCount=0;const faceLines=[];
  for(const mesh of model.meshes){
    const p=mesh.positions,n=mesh.normals,uv=mesh.uvs;
    if(vertOff.has(p)){
      const vOff=vertOff.get(p);
      for(let i=0;i<mesh.indices.length;i+=3)
        faceLines.push('3 '+(mesh.indices[i]+vOff)+' '+(mesh.indices[i+1]+vOff)+' '+(mesh.indices[i+2]+vOff));
      continue;
    }
    vertOff.set(p,vCount);const vOff=vCount;
    for(let i=0;i<p.length/3;i++){
      out+=p[i*3]+' '+p[i*3+1]+' '+p[i*3+2]+' '+
        (n?n[i*3]+' '+n[i*3+1]+' '+n[i*3+2]:'0 1 0')+' '+
        (uv?uv[i*2]+' '+uv[i*2+1]:'0 0')+'\n';
    }
    for(let i=0;i<mesh.indices.length;i+=3)
      faceLines.push('3 '+(mesh.indices[i]+vOff)+' '+(mesh.indices[i+1]+vOff)+' '+(mesh.indices[i+2]+vOff));
    vCount+=p.length/3;
  }
  return out+faceLines.join('\n')+'\n';
}
// minimal ZIP (store) for OBJ+textures bundle
function zipStore(files){
  const parts=[],centrals=[];let offset=0;
  for(const f of files){
    const name=new TextEncoder().encode(f.name),crc=crc32(f.data);
    const hdr=new Uint8Array(30),v=dv(hdr);
    v.setUint32(0,0x04034b50,true);v.setUint16(4,20,true);v.setUint16(6,0x0800,true);
    v.setUint32(14,crc,true);v.setUint32(18,f.data.length,true);v.setUint32(22,f.data.length,true);
    v.setUint16(26,name.length,true);
    parts.push(hdr,name,f.data);
    centrals.push({name,crc,size:f.data.length,off:offset});
    offset+=30+name.length+f.data.length;
  }
  const cdOff=offset;
  for(const c of centrals){
    const hdr=new Uint8Array(46),v=dv(hdr);
    v.setUint32(0,0x02014b50,true);v.setUint16(4,20,true);v.setUint16(6,20,true);
    v.setUint16(8,0x0800,true);v.setUint32(16,c.crc,true);
    v.setUint32(20,c.size,true);v.setUint32(24,c.size,true);
    v.setUint16(28,c.name.length,true);v.setUint32(42,c.off,true);
    parts.push(hdr,c.name);offset+=46+c.name.length;
  }
  const eocd=new Uint8Array(22),v=dv(eocd);
  v.setUint32(0,0x06054b50,true);v.setUint16(8,centrals.length,true);
  v.setUint16(10,centrals.length,true);v.setUint32(12,offset-cdOff,true);
  v.setUint32(16,cdOff,true);parts.push(eocd);
  return new Blob(parts,{type:'application/zip'});
}
async function exportGLB(model,texFormat){
  const binParts=[],bufferViews=[],accessors=[],meshes=[],materials=[],images=[],textures=[];
  let binOff=0;
  const addBuffer=(u8,target)=>{
    const pad=(4-(binOff%4))%4;
    if(pad){binParts.push(new Uint8Array(pad));binOff+=pad;}
    bufferViews.push({buffer:0,byteOffset:binOff,byteLength:u8.length,...(target?{target}:{})});
    binParts.push(u8);binOff+=u8.length;
    return bufferViews.length-1;
  };
  const accCache=new Map();
  const addAccessor=(u8,type,compType,count,minMax,srcArr)=>{
    if(srcArr&&accCache.has(srcArr))return accCache.get(srcArr);
    const bv=addBuffer(u8,compType===5125?34963:34962);
    accessors.push({bufferView:bv,componentType:compType,count,type,...(minMax||{})});
    const id=accessors.length-1;
    if(srcArr)accCache.set(srcArr,id);
    return id;
  };
  for(const mesh of model.meshes){
    const p=mesh.positions;
    let mn=[1e9,1e9,1e9],mx=[-1e9,-1e9,-1e9];
    for(let i=0;i<p.length;i+=3)for(let a=0;a<3;a++){
      mn[a]=Math.min(mn[a],p[i+a]);mx[a]=Math.max(mx[a],p[i+a]);}
    const attrs={
      POSITION:addAccessor(new Uint8Array(p.buffer,p.byteOffset,p.byteLength),'VEC3',5126,p.length/3,{min:mn,max:mx},p)};
    if(mesh.normals&&mesh.normals.length)
      attrs.NORMAL=addAccessor(new Uint8Array(mesh.normals.buffer,mesh.normals.byteOffset,mesh.normals.byteLength),'VEC3',5126,mesh.normals.length/3,null,mesh.normals);
    if(mesh.uvs&&mesh.uvs.length)
      attrs.TEXCOORD_0=addAccessor(new Uint8Array(mesh.uvs.buffer,mesh.uvs.byteOffset,mesh.uvs.byteLength),'VEC2',5126,mesh.uvs.length/2,null,mesh.uvs);
    if(mesh.joints&&mesh.weights){
      attrs.JOINTS_0=addAccessor(new Uint8Array(mesh.joints.buffer,mesh.joints.byteOffset,mesh.joints.byteLength),'VEC4',5123,mesh.joints.length/4,null,mesh.joints);
      attrs.WEIGHTS_0=addAccessor(new Uint8Array(mesh.weights.buffer,mesh.weights.byteOffset,mesh.weights.byteLength),'VEC4',5126,mesh.weights.length/4,null,mesh.weights);
    }
    const idxAcc=addAccessor(new Uint8Array(mesh.indices.buffer,mesh.indices.byteOffset,mesh.indices.byteLength),'SCALAR',5125,mesh.indices.length);
    const mat={name:mesh.material||'material',pbrMetallicRoughness:{metallicFactor:0,roughnessFactor:0.9}};
    if(mesh.textureCanvas){
      const fmt=texFormat==='jpg'?'jpg':'png';
      const bytes=await textureBytes(mesh,fmt);
      const bv=addBuffer(bytes);
      images.push({bufferView:bv,mimeType:fmt==='jpg'?'image/jpeg':'image/png',
        name:(mesh.material||'texture')});
      textures.push({source:images.length-1});
      mat.pbrMetallicRoughness.baseColorTexture={index:textures.length-1};
    }
    materials.push(mat);
    meshes.push({name:mesh.name||'mesh',primitives:[{attributes:attrs,indices:idxAcc,material:materials.length-1}]});
  }
  const nodes=[],scenes=[{nodes:[]}];
  let skin=null;
  if(model.bones&&model.bones.length){
    const ibm=new Float32Array(model.bones.length*16);
    model.bones.forEach((b,i)=>{
      ibm.set(b.inverseBindMatrix||mat4Identity(),i*16);
      nodes.push({name:b.name||('bone'+i),translation:b.pos,
        ...(b.rotation?{rotation:b.rotation}:{}),children:[]});
    });
    model.bones.forEach((b,i)=>{
      if(b.parent>=0)nodes[b.parent].children.push(i);
      else scenes[0].nodes.push(i);
    });
    nodes.forEach(n=>{if(!n.children.length)delete n.children;});
    const ibmAcc=addAccessor(new Uint8Array(ibm.buffer),'MAT4',5126,model.bones.length);
    skin={joints:model.bones.map((_,i)=>i),inverseBindMatrices:ibmAcc,
      skeleton:scenes[0].nodes[0]};
  }
  const meshNodeStart=nodes.length;
  meshes.forEach((m,i)=>{
    nodes.push({name:m.name,mesh:i,...(skin?{skin:0}:{})});
    scenes[0].nodes.push(meshNodeStart+i);
  });
  const bin=concat(binParts);
  const gltf={asset:{version:'2.0',generator:'DLS27 Studio'},scene:0,scenes,nodes,meshes,materials,
    accessors,bufferViews,buffers:[{byteLength:bin.length}],
    ...(images.length?{images,textures}:{}),...(skin?{skins:[skin]}:{})};
  let json=new TextEncoder().encode(JSON.stringify(gltf));
  const jpad=(4-(json.length%4))%4;
  if(jpad)json=concat([json,new Uint8Array(jpad).fill(0x20)]);
  const bpad=(4-(bin.length%4))%4;
  const binPadded=bpad?concat([bin,new Uint8Array(bpad)]):bin;
  const total=12+8+json.length+8+binPadded.length;
  const head=new Uint8Array(12),v=dv(head);
  v.setUint32(0,0x46546c67,true);v.setUint32(4,2,true);v.setUint32(8,total,true);
  const jh=new Uint8Array(8);dv(jh).setUint32(0,json.length,true);dv(jh).setUint32(4,0x4e4f534a,true);
  const bh=new Uint8Array(8);dv(bh).setUint32(0,binPadded.length,true);dv(bh).setUint32(4,0x004e4942,true);
  return new Blob([head,jh,json,bh,binPadded],{type:'model/gltf-binary'});
}

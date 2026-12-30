// ===== FTTM (.ftm) + CRM0 (.crm) parser — reverse-engineered from DLS27 =====
function cstr(u8,off,size){
  let end=off;while(end<off+size&&u8[end])end++;
  return new TextDecoder().decode(u8.subarray(off,end));
}
function snorm16(v){return Math.max(v,-32767)/32767;}
function deltaIndices(u8,off,count){
  const v=dv(u8),out=new Uint32Array(count);let cur=0;
  for(let i=0;i<count;i++){
    cur=(cur+v.getInt16(off+i*2,true))&0xffff;
    out[i]=cur;
  }
  return out;
}
function parseFTMMesh(u8,sec,materials){
  const v=dv(u8);
  const U=o=>v.getUint32(sec+o,true),F=o=>v.getFloat32(sec+o,true);
  const headerSize=U(44),vertexBytes=U(56),indexBytes=U(64);
  const descOff=U(68),groupCount=U(72),groupOff=U(76);
  const remapOff=U(80),remapCnt=U(84),usedOff=U(88),usedCnt=U(92);
  const stride=v.getUint16(sec+104,true);
  const half=[F(108),F(112),F(116)],center=[F(120),F(124),F(128)];
  const bindOff=U(200);
  const attrs=[];
  for(let q=sec+descOff;;q+=20){
    const fmt=v.getInt32(q,true),sem=v.getInt32(q+4,true),
          stream=v.getInt32(q+8,true),off=v.getInt32(q+12,true);
    if(fmt===-1)break;
    attrs.push({fmt,sem,stream,off});
  }
  const groups=[];
  for(let i=0;i<groupCount;i++){
    const q=sec+groupOff+i*12;
    groups.push({material:v.getUint16(q,true),
      triangles:v.getUint16(q+2,true),indexStart:v.getUint32(q+4,true)});
  }
  const vertCount=Math.floor(vertexBytes/stride),vbase=sec+headerSize;
  const positions=new Float32Array(vertCount*3);
  let normals=null,uvs=null,joints=null,weights=null;
  for(const a of attrs){
    if(a.sem===3)normals=new Float32Array(vertCount*3);
    if(a.sem===5&&a.stream===0)uvs=new Float32Array(vertCount*2);
    if(a.sem===2)joints=new Uint16Array(vertCount*4);
    if(a.sem===1)weights=new Float32Array(vertCount*4);
  }
  for(let i=0;i<vertCount;i++){
    const base=vbase+i*stride;
    for(const a of attrs){
      const p=base+a.off;
      if(a.sem===0&&a.fmt===2){
        positions[i*3]=v.getFloat32(p,true);
        positions[i*3+1]=v.getFloat32(p+4,true);
        positions[i*3+2]=v.getFloat32(p+8,true);
      }else if(a.sem===0&&a.fmt===26){
        for(let k=0;k<3;k++)
          positions[i*3+k]=center[k]+snorm16(v.getInt16(p+k*2,true))*half[k];
      }else if(a.sem===3&&normals){
        for(let k=0;k<3;k++)normals[i*3+k]=snorm16(v.getInt16(p+k*2,true));
      }else if(a.sem===5&&a.stream===0&&uvs){
        uvs[i*2]=v.getUint16(p,true)/65535;
        uvs[i*2+1]=v.getUint16(p+2,true)/65535;
      }else if(a.sem===2&&joints){
        for(let k=0;k<4;k++)joints[i*4+k]=u8[p+k];
      }else if(a.sem===1&&weights){
        for(let k=0;k<4;k++)weights[i*4+k]=v.getUint16(p+k*2,true)/65535;
      }
    }
  }
  const allIndices=deltaIndices(u8,vbase+vertexBytes,indexBytes/2);
  const usedBones=usedOff?Array.from(u8.subarray(sec+usedOff,sec+usedOff+usedCnt)):[];
  // map vertex bone indices through used_bones palette
  if(joints&&usedBones.length){
    for(let i=0;i<joints.length;i++)
      if(joints[i]<usedBones.length)joints[i]=usedBones[joints[i]];
  }
  const bindMatrices=[];
  if(bindOff&&remapOff>bindOff){
    const n=Math.floor((remapOff-bindOff)/64);
    for(let i=0;i<n;i++){
      const m=new Float32Array(16);
      for(let k=0;k<16;k++)m[k]=v.getFloat32(sec+bindOff+i*64+k*4,true);
      bindMatrices.push(m);
    }
  }
  // split into material groups (dedupe identical ranges)
  const meshes=[],seen=new Set();
  const groupList=groups.length?groups:[{material:0,triangles:allIndices.length/3,indexStart:0}];
  for(const g of groupList){
    const key=g.indexStart+':'+g.triangles;
    if(seen.has(key))continue;seen.add(key);
    const mat=materials[g.material]||{name:'material'+g.material,texture:''};
    meshes.push({
      name:mat.name,material:mat.name,textureName:mat.texture,
      positions,normals,uvs,joints,weights,
      indices:allIndices.slice(g.indexStart,g.indexStart+g.triangles*3),
      shared:true,
    });
  }
  return{meshes,vertCount,usedBones,bindMatrices,
    bboxMin:[F(20),F(24),F(28)],bboxMax:[F(32),F(36),F(40)]};
}
function parseFTM(u8){
  const v=dv(u8),materials=[],rawMeshes=[];
  let name=null,skeleton=null,off=0;
  const sections=[];
  while(off+8<=u8.length){
    const typ=v.getUint32(off,true),size=v.getUint32(off+4,true);
    if(size<8||off+size>u8.length)break;
    sections.push({typ,off,size});
    if(typ===37){
      const bones=v.getUint32(off+8,true);
      skeleton={boneCount:bones,remap:Array.from(u8.subarray(off+16,off+16+2*bones))};
    }else if(typ===45){
      name=cstr(u8,off+10,34);
    }else if(typ===49){
      rawMeshes.push({sec:off,size,name,skeleton});
      name=null;skeleton=null;
    }else if(typ===20){
      materials.push({texture:cstr(u8,off+30,256),name:cstr(u8,off+286,64)});
    }
    off+=size;
  }
  // LOD detection: meshes named X_0..X_4 with same prefix are LODs
  const lods=rawMeshes.map(m=>m.name||'mesh');
  const isLodSet=rawMeshes.length>1&&
    lods.every(n=>/_\d+$/.test(n))&&
    new Set(lods.map(n=>n.replace(/_\d+$/,''))).size===1;
  const chosen=isLodSet?[rawMeshes[0]]:rawMeshes;
  const meshes=[];let bones=[];
  for(const rm of chosen){
    const parsed=parseFTMMesh(u8,rm.sec,materials);
    for(const mesh of parsed.meshes){if(!mesh.indices.length)continue;mesh.lodName=rm.name;meshes.push(mesh);}
    if(rm.skeleton&&rm.skeleton.boneCount){
      const n=rm.skeleton.boneCount;
      bones=[];
      for(let i=0;i<n;i++){
        // inverse-bind matrix (row-major, translation in last row) -> bone pos approx
        const ibm=parsed.bindMatrices[i];
        let pos=[0,0,0],inv=null;
        if(ibm){
          // transpose to column-major for glTF
          inv=new Float32Array(16);
          for(let r=0;r<4;r++)for(let c=0;c<4;c++)inv[c*4+r]=ibm[r*4+c];
          // row-vector convention: bind translation = -t_ibm * R_ibm^T
          const t=[ibm[12],ibm[13],ibm[14]];
          pos=[0,1,2].map(c=>-(t[0]*ibm[c*4]+t[1]*ibm[c*4+1]+t[2]*ibm[c*4+2]));
        }
        bones.push({name:'bone_'+i,parent:-1,pos,inverseBindMatrix:inv});
      }
      // hierarchy not stored: connect via minimum spanning tree (nearest bones)
      if(bones.length>1){
        const inTree=new Set([0]);
        while(inTree.size<bones.length){
          let best=null,bd=1e18;
          for(const a of inTree)for(let b=0;b<bones.length;b++){
            if(inTree.has(b))continue;
            const d=Math.hypot(bones[a].pos[0]-bones[b].pos[0],
              bones[a].pos[1]-bones[b].pos[1],bones[a].pos[2]-bones[b].pos[2]);
            if(d<bd){bd=d;best=[a,b];}
          }
          if(!best)break;
          bones[best[1]].parent=best[0];inTree.add(best[1]);
        }
      }
    }
  }
  return{meshes,bones,materials,
    lodNames:isLodSet?lods:null,rawMeshes,sections};
}
function halfFloat(h){
  const s=(h>>15)&1,e=(h>>10)&0x1f,f=h&0x3ff;
  if(e===0)return (s?-1:1)*f/1024*Math.pow(2,-14);
  if(e===31)return f?NaN:(s?-1:1)*Infinity;
  return (s?-1:1)*(1+f/1024)*Math.pow(2,e-15);
}
function parseCRM(u8){
  const v=dv(u8);
  const indexCount=v.getUint32(16,true),vertCount=v.getUint32(20,true);
  const name=cstr(u8,24,64),texture=cstr(u8,88,64);
  const indices=deltaIndices(u8,160,indexCount);
  const vbase=160+indexCount*2;
  const positions=new Float32Array(vertCount*3),
        normals=new Float32Array(vertCount*3),
        uvs=new Float32Array(vertCount*2),
        joints=new Uint16Array(vertCount*4),
        weights=new Float32Array(vertCount*4);
  let maxBone=0;
  for(let i=0;i<vertCount;i++){
    const p=vbase+i*32;
    for(let k=0;k<3;k++)positions[i*3+k]=halfFloat(v.getUint16(p+k*2,true));
    for(let k=0;k<3;k++)normals[i*3+k]=snorm16(v.getInt16(p+8+k*2,true));
    uvs[i*2]=v.getUint16(p+16,true)/65535;
    uvs[i*2+1]=v.getUint16(p+18,true)/65535;
    const bone=v.getUint32(p+28,true);
    joints[i*4]=bone;weights[i*4]=1;
    if(bone>maxBone)maxBone=bone;
  }
  const bones=[];
  for(let i=0;i<=maxBone;i++)bones.push({name:'bone_'+i,parent:-1,pos:[0,0,0],_n:0});
  for(let i=0;i<vertCount;i++){
    const b=bones[joints[i*4]];
    b.pos[0]+=positions[i*3];b.pos[1]+=positions[i*3+1];b.pos[2]+=positions[i*3+2];b._n++;
  }
  bones.forEach(b=>{if(b._n)b.pos=b.pos.map(v=>v/b._n);delete b._n;});
  for(let i=1;i<bones.length;i++)bones[i].parent=i-1;
  return{meshes:[{name,material:name,textureName:texture,positions,normals,uvs,
    joints,weights,indices}],bones,materials:[{name,texture}]};
}

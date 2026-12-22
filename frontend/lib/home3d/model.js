// The 3D home, designed and written by Anudeep GRS (branch 3d, commit e6cb4fc).
// Changed here: it builds everything inside makeModel, so each opening gives the same
// house and leaves nothing behind; the front door can open; the panel canvas is passed in.
// Original scale model. One unit is one metre. North is -Z.
import * as T from 'three';
import {RoundedBoxGeometry} from 'three/addons/geometries/RoundedBoxGeometry.js';
import {mergeGeometries} from 'three/addons/utils/BufferGeometryUtils.js';

export function makeModel(panelCanvas){
const V=(...p)=>new T.Vector3(...p);
const materials=new Map();
function mat(c){
  if(c.isMaterial)return c;
  if(!materials.has(c))materials.set(c,new T.MeshStandardMaterial({color:c,roughness:.81}));
  return materials.get(c);
}
function painted(w,h,paint){
  const canvas=document.createElement('canvas');canvas.width=w;canvas.height=h;
  paint(canvas.getContext('2d'));
  const map=new T.CanvasTexture(canvas);map.colorSpace=T.SRGBColorSpace;
  map.anisotropy=4;
  return new T.MeshStandardMaterial({map});
}
let seed=8191;
function rand(){seed=(seed*16807)%2147483647;return seed/2147483647}
const oak=painted(1024,768,c=>{
  c.fillStyle='#795437';c.fillRect(0,0,1024,768);
  for(let j=0;j<32;j++)for(let i=-1;i<5;i++){
    const x=i*242+((j*79)%242),y=j*24;
    c.fillStyle='hsl(30 39% '+(55+rand()*15)+'%)';c.fillRect(x,y,241,23.3);
    for(let k=0;k<70;k++){
      c.fillStyle=rand()>.5?'#6d311122':'#ffe8c622';
      c.fillRect(x+rand()*130,y+rand()*23,rand()*109,.75);
    }
  }
});
const rug=painted(512,512,c=>{
  c.fillStyle='#d2bba0';c.fillRect(0,0,512,512);
  for(let i=0;i<512;i+=3){c.fillStyle='#fbeedf40';c.fillRect(i,0,1,512)}
  c.strokeStyle='#8d6647';c.lineWidth=3;
  for(const v of [8,16,37,43])c.strokeRect(v,v,512-2*v,512-2*v);
  c.strokeStyle='#ad8364';c.lineWidth=2;
  for(let j=0;j<6;j++)for(let i=0;i<6;i++){
    const x=81+i*70,y=81+j*70;c.beginPath();c.moveTo(x,y-30);c.lineTo(x+28,y);c.lineTo(x,y+30);c.lineTo(x-28,y);c.closePath();c.stroke();
  }
});
const art=painted(256,320,c=>{
  c.fillStyle='#e9dbbe';c.fillRect(0,0,256,320);
  for(const [x,y,r,col] of [[87,97,53,'#d4784c'],[196,299,171,'#858366'],[17,322,139,'#304743'],[204,342,110,'#aa6047']]){
    c.beginPath();c.arc(x,y,r,0,7);c.fillStyle=col;c.fill();
  }
});
const stone=painted(512,512,c=>{
  c.fillStyle='#d3cabb';c.fillRect(0,0,512,512);
  for(let k=0;k<4500;k++){
    c.fillStyle=k%2?'#43353525':'#fff8ed77';
    c.fillRect(rand()*512,rand()*512,rand()*4,rand()*5);
  }
});
const grass=painted(512,512,c=>{
  c.fillStyle='#50664a';c.fillRect(0,0,512,512);
  for(let i=0;i<52000;i++){
    c.fillStyle=i%2?'#a9b36f40':'#18291a33';c.fillRect(rand()*512,rand()*512,2,3);
  }
});
const glow=c=>new T.MeshBasicMaterial({color:c});
const bronze='#9a6539',dark='#273035',wall='#e5dfd2',wood='#975f3e',pale='#f6ede1',teal='#396661';
const white=glow('#fff2cd'),lit=glow('#ffe1a1'),mint=glow('#5ff7da');
const ao=painted(128,128,c=>{
  const g=c.createRadialGradient(64,64,0,64,64,64);
  g.addColorStop(0,'#1f110aaa');g.addColorStop(.55,'#28150c77');g.addColorStop(1,'#28150c00');c.fillStyle=g;c.fillRect(0,0,128,128);
});
ao.transparent=true;ao.depthWrite=false;
function group(parent,x=0,y=0,z=0,ry=0){
  const g=new T.Group();g.position.set(x,y,z);g.rotation.y=ry;parent.add(g);return g;
}
function mesh(g,geo,m,x,y,z){
  const a=new T.Mesh(geo,mat(m));a.position.set(x,y,z);a.receiveShadow=true;
  a.castShadow=!a.material.transparent && !a.material.isMeshBasicMaterial;g.add(a);return a;
}
function box(g,m,x,y,z,w,h,d,r=0){
  return mesh(g,r?new RoundedBoxGeometry(w,h,d,2,r):new T.BoxGeometry(w,h,d),m,x,y,z);
}
function cyl(g,m,x,y,z,r,h,base=r,n=18){
  return mesh(g,new T.CylinderGeometry(r,base,h,n),m,x,y,z);
}
function ball(g,m,x,y,z,w,h,d){
  const a=mesh(g,new T.SphereGeometry(1,12,9),m,x,y,z);a.scale.set(w,h,d);return a;
}
function rod(g,m,a,b,r=.018){
  const p=V(...a),q=V(...b),dir=q.clone().sub(p),center=p.add(q).multiplyScalar(.5);
  const shape=cyl(g,m,...center.toArray(),r,dir.length(),r,8);
  shape.quaternion.setFromUnitVectors(V(0,1,0),dir.normalize());
  return shape;
}
function shade(g,x,z,w,d,y=.015){const a=mesh(g,new T.PlaneGeometry(w,d),ao,x,y,z);a.rotation.x=-Math.PI/2}
function legs(g,x,z,w,d,h,m=dark){
  for(const sx of [-1,1])for(const sz of [-1,1])
    rod(g,m,[x+sx*w*.48,0,z+sz*d*.48],[x+sx*w*.38,h,z+sz*d*.38],.033);
}
function plant(g,x,y,z,s=1){
  const p=group(g,x,y,z);p.scale.setScalar(s);
  shade(p,0,0,.84,.84);cyl(p,pale,0,.22,0,.26,.44,.20);cyl(p,'#523f35',0,.446,0,.23,.02);
  for(let i=0;i<13;i++){
    const t=i*2.4,h=.63+rand()*.77,r=.12+rand()*.25;
    const a=[Math.sin(t)*r,h,Math.cos(t)*r];
    rod(p,'#3c623c',[0,.4,0],a,.009);
    const leaf=ball(p,['#28603d','#568348','#7c954e'][i%3],...a,.105,.32,.038);
    leaf.rotation.order='YXZ';leaf.rotation.y=t;leaf.rotation.x=.55+rand()*.78;
  }
}
function books(g,x,y,z){
  for(let i=0;i<4;i++)box(g,[teal,pale,'#a75432','#d7b48f'][i],x,y+.025+i*.05,z,.36,.047,.245).rotation.y=i*.14;
}
function frame(g,x,y,z,width,height,angle=0){
  const p=group(g,x,y,z,angle);
  box(p,wood,0,0,0,width,height,.055);box(p,pale,0,0,.031,width-.055,height-.055,.015);
  box(p,art,0,0,.044,width-.16,height-.16,.012);
}
function chair(g,x,z,angle=0){
  const p=group(g,x,0,z,angle);legs(p,0,0,.5,.45,.46,wood);
  box(p,'#c78756',0,.46,0,.55,.105,.48,.05);
  for(const a of [-1,1])rod(p,wood,[a*.2,.42,-.18],[a*.23,.89,-.26],.022);
  box(p,'#aa693b',0,.83,-.24,.55,.21,.085,.04).rotation.x=-.13;
  shade(p,0,0,.9,.8);
}
function sofa(g,x,z,angle,c){
  const p=group(g,x,0,z,angle);
  shade(p,0,0,4.3,1.95);legs(p,0,0,2.9,.94,.22);
  box(p,c,0,.31,0,2.98,.31,1.05,.12);
  box(p,c,0,.63,-.41,2.95,.72,.26,.12);
  for(const a of [-1,1])box(p,c,a*1.39,.58,0,.25,.56,1.04,.113);
  for(let i=-1;i<=1;i++){
    box(p,c,i*.83,.526,.12,.82,.23,.76,.10);
    box(p,c,i*.83,.81,-.234,.815,.58,.23,.10).rotation.x=-.16;
  }
  for(const i of [-1,1]){
    const cushion=box(p,i<0?'#cb7953':'#ecdfb6',i*.95,.856,.023,.45,.45,.21,.099);
    cushion.rotation.set(-.29,i*-.3,.22*i);
  }
}
function roomLiving(g,fake=false){
  box(g,rug,-2.53,.013,1.22,3.66,.021,3.35);
  sofa(g,-1.07,1.31,-Math.PI/2,fake?'#9b8d7e':'#43837c');
  box(g,wood,-4.57,.32,1.17,.67,.52,2.73,.035);
  for(let j=0;j<3;j++)box(g,'#bd8c63',-4.226,.33,.26+j*.91,.024,.408,.878);
  box(g,dark,-4.71,1.37,1.16,.086,1.31,2.3,.035);
  box(g,fake?'#684864':'#172f3c',-4.66,1.37,1.16,.02,1.22,2.21);
  box(g,dark,-4.4,.654,1.16,.15,.124,1.33,.04);
  cyl(g,wood,-2.72,.39,1.29,.68,.095);cyl(g,'#734b35',-2.72,.20,1.29,.286,.37);
  shade(g,-2.72,1.29,1.8,1.8,.03);
  books(g,-2.73,.44,1.3);plant(g,-2.4,.44,1.31,.23);
  plant(g,-4.45,0,3.0,.57);plant(g,-.42,0,-.77,.75);
  box(g,wood,-1.03,.55,3.04,.83,.085,.67,.04);legs(g,-1.03,3.04,.78,.64,.55);
}
function kitchen(g){
  for(let k=0;k<7;k++){
    const x=-4.52+k*.73;
    box(g,'#a5734c',x,.485,-3.06,.72,.93,.828,.015);
    for(let j=0;j<3;j++){
      box(g,'#c79265',x,.247+j*.28,-2.636,.703,.262,.035);
      box(g,bronze,x,.31+j*.28,-2.599,.31,.023,.035);
    }
    if(k===0||k>4){
      box(g,'#f2e6d4',x,2.10,-3.19,.716,.9,.53,.02);
      box(g,bronze,x-.273,1.83,-2.90,.02,.18,.025);
    }
  }
  box(g,stone,-2.33,.994,-3.045,5.18,.09,.92,.025);
  box(g,dark,-3.19,1.046,-3.05,1.03,.026,.62,.012);
  for(let i=0;i<4;i++)cyl(g,'#586064',-3.45+(i%2)*.51,1.065,-3.2+Math.floor(i/2)*.30,.124,.019);
  cyl(g,'#a85830',-3.43,1.16,-2.88,.16,.18);cyl(g,dark,-3.43,1.26,-2.88,.17,.03);
  box(g,'#838889',-1.61,1.046,-3.03,.75,.03,.5,.014);
  box(g,'#364449',-1.61,1.065,-3.03,.615,.023,.42);
  rod(g,dark,[-1.61,1.03,-3.34],[-1.61,1.42,-3.34],.027);
  rod(g,dark,[-1.61,1.42,-3.34],[-1.61,1.42,-3.07],.026);
  plant(g,-.53,1.04,-3,.35);
  box(g,'#465d56',-2.74,.48,-1.27,2.85,.96,.86,.025);
  box(g,stone,-2.74,.995,-1.24,3.06,.102,1.13,.038);
  for(let i=0;i<3;i++)chair(g,-3.6+i*.88,-.32,Math.PI);
  cyl(g,pale,-3.27,1.124,-1.2,.26,.145,.13);
  for(let j=0;j<7;j++)ball(g,j%2?'#dc7726':'#caab47',-3.27+.155*Math.sin(j),1.2,-1.2+.155*Math.cos(j),.079,.08,.079);
  for(let j=0;j<2;j++){
    const x=-3.49+j*1.51;
    rod(g,dark,[x,2.78,-1.27],[x,2.09,-1.27],.012);
    cyl(g,bronze,x,2.045,-1.27,.065,.23,.235);cyl(g,lit,x,1.933,-1.27,.215,.016);
  }
}
function bedroom(g){
  box(g,'#babbb1',2.93,.025,-1.68,3.18,.03,3.23);
  box(g,wood,2.97,.243,-1.74,2.32,.39,2.9,.05);
  box(g,'#b78b69',2.97,.74,-3.17,2.4,1.4,.2,.09);
  for(let i=0;i<8;i++)box(g,'#b1835e',1.943+i*.295,.925,-3.052,.29,.992,.08,.04);
  box(g,pale,2.97,.541,-1.68,2.238,.367,2.71,.15);
  box(g,'#e9d6b9',2.97,.732,-1.326,2.28,.268,2.07,.13);
  box(g,'#ad5c42',2.97,.858,-.789,2.30,.115,.79,.045);
  for(let j=0;j<4;j++)box(g,'#d99a75',2.97,.919,-.47-j*.077,2.192,.009,.019);
  for(const i of [-1,1]){
    box(g,pale,2.97+.54*i,.838,-2.708,1.015,.287,.645,.126).rotation.x=.16;
    box(g,wood,2.97+1.585*i,.312,-2.862,.66,.58,.69,.04);
    const x=2.97+1.585*i;
    cyl(g,bronze,x,.8,-2.86,.053,.37);cyl(g,lit,x,1.057,-2.86,.16,.293,.214);
    cyl(g,dark,x,.624,-2.86,.129,.028);
  }
  frame(g,2.96,2.053,-3.41,1.15,.89);
  plant(g,4.51,0,-.37,.84);
}
function windowWall(p,w,start,end){
  if(end-start<.3){
    box(p,wall,0,1.39,0,w,2.78,.145);
    box(p,wood,0,.079,.082,w,.147,.036);
    return;
  }
  const left=start+w/2,right=w/2-end,center=(start+end)/2,d=end-start;
  box(p,wall,-w/2+left/2,1.39,0,left,2.78,.145);
  box(p,wall,w/2-right/2,1.39,0,right,2.78,.145);
  box(p,wall,center,.373,0,d,.746,.145);
  box(p,wall,center,2.62,0,d,.32,.145);
  box(p,wood,center,.755,0,d+.06,.065,.256);
  for(const a of [start,center,end])box(p,dark,a,1.614,0,.052,1.686,.098);
  for(const y of [.796,2.421])box(p,dark,center,y,0,d,.05,.099);
  const glass=new T.MeshBasicMaterial({color:'#9dd8df',transparent:true,opacity:.19,depthWrite:false});
  box(p,glass,center,1.607,0,d,1.63,.018);
  for(const dir of [-1,1])for(let j=0;j<6;j++)
    cyl(p,'#d9cbb2',center+dir*(d*.5-j*.055),1.39,.146,.057,2.41,.071,9);
  rod(p,bronze,[start-.12,2.57,.143],[end+.12,2.57,.143]);
  box(p,wood,0,.079,.082,w,.147,.036);
}
function landscape(g,building){
  const foliage=group(building);
  box(g,'#394543',0,-.54,.41,13.85,.52,12.06,.18);
  box(g,grass,0,-.268,.41,13.72,.08,11.92);
  box(g,'#b9b2a1',0,-.143,0,10.59,.267,7.59);
  for(let j=0;j<5;j++)box(g,stone,2.0,-.14,3.87+j*.545,1.66,.192,.482,.029);
  for(const i of [-1,1]){
    for(let j=0;j<10;j++)box(g,'#876c50',i*6.72,.12,-4.55+j*1.108,.066,.697,1.077);
    for(let j=0;j<20;j++)ball(foliage,['#4b743b','#365e3e','#677c43'][j%3],i*(6.21+rand()*.18),.01,-4.47+j*.51,.42,.29+rand()*.34,.51);
    for(const z of [-4.13,.25,...(i===1?[4.94]:[])]){
      const x=i*5.827;
      cyl(g,'#61452c',x,.617,z,.064,1.9,.131);
      for(let j=0;j<16;j++){
        const a=rand()*6.28,r=rand()*.665;
        const leaf=ball(foliage,['#37613e','#5e7c3b','#476d44','#83944e'][j%4],x+Math.sin(a)*r,1.4+rand()*1.22-r*.49,z+Math.cos(a)*r,.48,.676,.48);
        leaf.rotation.z=rand()-.5;
      }
      shade(g,x,z,2.6,2.6,-.22);
    }
  }
  for(let j=0;j<3;j++)for(const x of [1,3]){
    const z=4.02+j*.94;
    cyl(g,dark,x,.025,z,.062,.49);cyl(g,lit,x,.226,z,.069,.132);cyl(g,dark,x,.315,z,.08,.063);
  }
  for(let i=0;i<20;i++)if(i<11||i>15){
    const x=-4.722+i*.52;
    ball(foliage,i%3?'#3b643f':'#678343',x,.038,4.13,.36,.29+rand()*.231,.48);
  }
  for(let j=0;j<4;j++)box(g,'#9d7954',0,.14+j*.18,-5.27,13.48,.156,.067);
  const leaves=new T.InstancedMesh(new T.SphereGeometry(1,10,7),mat('#ffffff'),foliage.children.length);
  foliage.children.forEach((leaf,index)=>{
    leaf.updateMatrix();
    leaves.setMatrixAt(index,leaf.matrix);leaves.setColorAt(index,leaf.material.color);
    leaf.geometry.dispose();
  });
  leaves.castShadow=leaves.receiveShadow=true;
  foliage.clear();foliage.add(leaves);
}

// Merge fixed meshes by material. Geometry that changes or can be selected stays separate.
function bake(root){
  root.updateWorldMatrix(true,true);
  const inv=root.matrixWorld.clone().invert(), batches=new Map();
  root.traverse(obj=>{
    if(!obj.isMesh)return;
    const part=obj.geometry.index?obj.geometry.toNonIndexed():obj.geometry;
    part.applyMatrix4(new T.Matrix4().multiplyMatrices(inv,obj.matrixWorld));
    if(!batches.has(obj.material))batches.set(obj.material,[]);
    batches.get(obj.material).push(part);
  });
  root.clear();
  for(const [material,parts] of batches){
    const geo=mergeGeometries(parts);
    mesh(root,geo,material,0,0,0);
    parts.forEach(part=>part.dispose());
  }
}
function phone(g){
  box(g,dark,0,0,0,.203,.036,.38,.017);
  box(g,glow('#59b9bb'),0,.019,0,.18,.005,.332);
  box(g,dark,0,.023,-.136,.06,.003,.01);
  for(let j=0;j<3;j++)box(g,white,0,.024,-.08+j*.048,.127,.003,.017);
}
function cameraModel(g){
  box(g,pale,0,.07,-.136,.118,.225,.105,.026);
  cyl(g,pale,0,.017,0,.161,.143,.15,32);
  cyl(g,'#848787',0,-.061,0,.15,.015,.15,32);
  ball(g,dark,0,-.072,0,.143,.118,.143);
  for(const [r,z,color] of [[.064,.12,'#171d25'],[.049,.133,'#617683'],[.041,.14,'#0b1e25']]){
    const ring=cyl(g,color,0,-.135,z,r,.032,r,24);
    ring.rotation.x=-1.12;
  }
  ball(g,'#a4c6d8',.016,-.13,.158,.009,.009,.006);
  ball(g,mint,.119,-.084,.075,.014,.014,.014);
}
function build(){
  const scene=new T.Scene(),nodes={},walls=[],root=group(scene),building=group(root);
  const fixed=group(building),roof=group(building),outer=group(building);
  const device=(key,x,y,z,a=0)=>{
    const g=group(root,x,y,z,a);nodes[key]=g;g.userData.key=key;return g;
  };
  landscape(fixed,building);
  box(fixed,oak,0,-.025,0,10,.05,7);
  roomLiving(fixed);bedroom(fixed);kitchen(fixed);
  for(const [x,z,a,w,start,end] of [[-2.1,-3.5,0,5.8,-1.16,1.19],[2.9,-3.5,0,4.2,-1.73,-1.57],[-5,0,Math.PI/2,7,1.07,3.02],[5,0,-Math.PI/2,7,-2.5,-.69],[-2.36,3.5,Math.PI,5.28,-1.4,1.78]]){
    const p=group(building,x,0,z,a);windowWall(p,w,start,end);bake(p);walls.push(p);
  }
  // Entrance and partial internal partitions are retained in the cutaway.
  box(fixed,wall,.832,1.37,-1.831,.15,2.74,3.42);
  box(fixed,wall,3.75,.62,.12,2.5,1.24,.16);
  box(fixed,wood,3.75,1.26,.12,2.54,.065,.18);
  box(outer,wall,3.75,2.028,.12,2.5,1.5,.16);
  for(let j=0;j<10;j++)box(fixed,wood,.814,1.272,1.04+j*.119,.056,2.544,.052);
  box(fixed,wood,.814,2.56,1.576,.1,.074,1.154);
  box(fixed,wall,.801,1.385,3.5,1.041,2.77,.144);
  box(fixed,wall,2.967,1.385,3.5,.61,2.77,.144);
  box(fixed,wall,2,2.554,3.5,1.37,.442,.144);
  // The door hangs on its left side, so it can swing into the house.
  const hinge=1.327,door=group(building,hinge,0,3.5);
  box(door,dark,2-hinge,1.16,0,1.346,2.327,.137);
  for(let i=0;i<8;i++)box(door,wood,1.47-hinge+i*.151,1.143,0,.144,2.22,.156);
  for(const s of [-1,1])rod(door,dark,[2.377-hinge,.74,s*.14],[2.377-hinge,1.43,s*.14],.026);
  box(outer,wall,4.14,1.385,3.5,1.74,2.77,.14);
  box(fixed,'#937b62',2,.016,2.74,1.44,.03,.735);
  plant(fixed,4.47,0,2.8,1.07);
  // Entry console and hardware.
  box(fixed,wood,4.55,.5,1.33,.63,.96,1.99,.035);box(fixed,stone,4.55,1.01,1.33,.71,.09,2.05,.025);
  const lock=device('lock',1.561,1.17,3.5);
  for(const s of [-1,1]){
    box(lock,dark,0,0,s*.117,.187,.39,.078,.033);
    box(lock,mint,0,.106,s*.16,.112,.023,.008);
    for(let j=0;j<9;j++)box(lock,'#aab9bc',.045*(j%3-1),.034-.049*Math.floor(j/3),s*.159,.018,.014,.008);
  }
  const hub=device('hub',4.54,1.135,.805);
  box(hub,dark,0,0,0,.456,.151,.46,.055);
  for(const s of [-1,1])rod(hub,dark,[.135,.04,s*.156],[.19,.476,s*.226],.022);
  for(let i=0;i<5;i++)box(hub,mint,-.23,0,-.12+i*.06,.01,.02,.025);
  const gate=device('gateway',4.49,1.15,1.533);
  box(gate,'#242e38',0,0,0,.422,.183,.51,.04);
  box(gate,mint,-.217,.02,0,.012,.019,.343);
  const board=device('panel',4.49,1.115,2.029);
  box(board,'#155c52',0,0,0,.33,.051,.258,.015);
  box(board,'#adb5b5',.076,.045,-.052,.11,.04,.083);
  box(board,dark,.14,.048,.051,.063,.046,.074);
  for(const side of [-1,1])for(let pin=0;pin<15;pin++)
    box(board,'#caa961',-.142+pin*.02,.031,side*.113,.012,.018,.009);
  box(board,dark,-.066,.047,-.035,.133,.045,.128,.009);
  const oled=new T.CanvasTexture(panelCanvas);
  oled.colorSpace=T.SRGBColorSpace;
  const display=mesh(board,new T.PlaneGeometry(.115,.06),new T.MeshBasicMaterial({map:oled}),-.066,.071,-.035);
  display.rotation.order="YXZ";display.rotation.y=-Math.PI/2;display.rotation.x=-Math.PI/2;
  const lamps=[];
  for(let i=0;i<4;i++){
    const led=glow('#384145');lamps.push(led);
    cyl(board,led,-.1+i*.066,.044,.069,.018,.034);
  }
  const speaker=device('speaker',-1.068,.60,3.077);
  cyl(speaker,dark,0,.149,0,.159,.298,.158);
  cyl(speaker,mint,0,.298,0,.146,.018);cyl(speaker,dark,0,.312,0,.136,.016);
  phone(device('owner_phone',-2.995,.473,1.451,.36));
  phone(device('guest_phone',-2.288,1.073,-1.24,.75));
  const laptop=device('attacker',-3.62,.09,5.102,.28);
  box(laptop,'#939fa5',0,0,0,.923,.057,.606,.022);
  box(laptop,dark,0,.032,-.039,.793,.009,.31);
  const screen=group(laptop,0,.292,-.35);screen.rotation.x=-.22;
  box(screen,dark,0,0,0,.921,.551,.037,.013);box(screen,'#3b596d',0,0,.02,.855,.484,.006);
  for(let i=0;i<6;i++)box(screen,mint,-.18,.15-i*.04,.025,.21+rand()*.195,.006,.005);
  box(fixed,wood,-3.62,.0,5.102,1.42,.116,.84,.046);box(fixed,dark,-3.62,-.148,5.102,.39,.17,.358);
  for(const x of [-4.14,-3.1])box(fixed,wood,x,.08,5.1,.045,.06,.83);
  const cam=device('camera',-4.68,2.48,3.257,2.39);cameraModel(cam);
  const socket=device('bulb',-2.56,2.49,1.12);
  cyl(socket,bronze,0,.194,0,.064,.235);const filament=glow('#fff4c1');
  ball(socket,filament,0,-.072,0,.184,.192,.184);
  for(let j=0;j<8;j++)rod(socket,bronze,[0,.108,0],[Math.sin(j*.785)*.293,-.095,Math.cos(j*.785)*.293],.009);
  const bulb=new T.PointLight('#ffd095',10,5.8,1.75);bulb.position.set(-2.56,2.09,1.12);root.add(bulb);
  const kitchenLight=new T.PointLight('#ffcc91',5,4,1.6);kitchenLight.position.set(-2.32,2.04,-1.86);root.add(kitchenLight);
  const nightstand=new T.PointLight('#ffb462',6,4,1.58);nightstand.position.set(2.53,1.8,-2.63);root.add(nightstand);
  box(roof,dark,0,2.855,0,10.55,.218,7.59);
  for(let i=0;i<45;i++)box(roof,'#46535a',-5.14+i*.234,2.983,0,.036,.048,7.53);
  box(roof,wood,0,2.754,0,10.6,.069,7.67);
  // Detached display plinth. Only the separate set below is used by the decoy lens.
  const fake=device('decoy_camera',-6.01,.941,5.343,0);
  cameraModel(fake);
  box(fake,'#39354e',0,-.715,0,1.061,.91,.955,.051);
  cyl(fake,'#47435d',0,-.173,0,.076,.245);
  for(let i=0;i<6;i++)box(fake,'#181629',0,-.49-.084*i,.479,.69,.034,.016);
  box(fake,glow('#c3a1ff'),0,-.263,0,1.04,.023,.94);
  const stage=group(scene);roomLiving(stage,true);
  box(stage,oak,-2.06,-.03,.95,6,.05,5.27);
  box(stage,'#8794a6',-2.075,1.41,-1.581,6,2.82,.15);
  box(stage,'#aebace',-5,1.41,1.006,.14,2.82,5.2);
  box(stage,'#cad4db',.839,1.41,.981,.15,2.82,5.2);
  box(stage,'#e7dbc8',-2.09,2.875,.987,6,.13,5.2);
  frame(stage,-2.459,1.68,-1.478,1.68,1.18);
  plant(stage,-4.313,0,-.956);
  const cloneCam=group(stage,-4.68,2.48,3.257,2.39);cameraModel(cloneCam);
  for(const g of [fixed,door,roof,outer,stage,...Object.values(nodes)])bake(g);
  const fill=new T.HemisphereLight('#fff4df','#c4b6ab',1.66);
  const sun=new T.DirectionalLight('#ffead4',2.07);sun.position.set(-6,11,6);sun.castShadow=true;
  Object.assign(sun.shadow.camera,{left:-10,right:10,bottom:-10,top:10,near:.1,far:30});
  sun.shadow.camera.updateProjectionMatrix();sun.shadow.mapSize.set(1024,1024);sun.shadow.bias=-.0004;sun.shadow.normalBias=.016;
  scene.add(root,stage,fill,sun);
  const ceiling=box(building,wall,0,2.838,0,10,.092,7);
  stage.visible=false;roof.visible=false;ceiling.visible=false;
  function update(state,night){
    oled.needsUpdate=true;
    for(const [key,g] of Object.entries(nodes))g.visible=lenses(key)||state.online[key]!==false;
    for(const [i,on] of state.lights.entries())lamps[i].color.set(on?['#4effbd','#ffc13e','#ff5353','#7aeaff'][i]:'#384145');
    // null: nobody told us, so the bulb looks neither on nor off.
    bulb.intensity=state.lamp===null?3:state.lamp?9.7:0;
    filament.color.set(state.lamp===null?'#b9c4c9':state.lamp?'#fff7ca':'#8e8981');
    fill.intensity=night?.49:1.26;sun.intensity=night?.34:1.97;
    sun.color.set(night?'#94bbff':'#ffe7c7');
    scene.background=new T.Color(night?'#111a23':'#27333b');
  }
  function swing(angle){
    door.rotation.y=lock.rotation.y=angle;
    const reach=1.561-hinge;
    lock.position.set(hinge+reach*Math.cos(angle),1.17,3.5-reach*Math.sin(angle));
  }
  function lenses(key){return key==="camera"||key==="decoy_camera"}
  function cut(position,showRoof,feed){
    stage.visible=feed==='decoy_camera';root.visible=!stage.visible;
    roof.visible=showRoof&&!feed;outer.visible=!!feed||showRoof;ceiling.visible=!!feed;
    walls.forEach((w,i)=>w.visible=!!feed||showRoof||(i<2?position.z>-3.5:i===2?position.x>-5:i===3?position.x<5:position.z<3.5));
  }
  return {scene,nodes,update,cut,swing,sun,stage,root};
}
return build();
}

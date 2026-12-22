// Camera, views and drawing for the 3D home, written by Anudeep GRS (branch 3d, commit e6cb4fc).
// Changed here: it reads the input made in input.ts, draws the stops it is given,
// can open the door, shows the effects in effects.js, and cleans up completely.
// It only shows, and decides nothing.
import * as T from 'three';
import {OrbitControls} from 'three/addons/controls/OrbitControls.js';
import {makeModel} from './model.js';
import {makeEffects} from './effects.js';

const V=(...p)=>new T.Vector3(...p);
const presets={
  home:[[0,.12,1.24],[7.4,16.1,21.8]],
  // From the attacker's laptop and the decoy to the gateway and the lock.
  front:[[-.55,.55,3.1],[1.9,8.1,17.4]],
  // The front door and the gateway together.
  door:[[1.9,.75,2.7],[3.1,5.9,12.6]],
  living:[[-2.42,.64,1.18],[2.4,5.7,6.9]],
  kitchen:[[-2.52,.86,-1.76],[.14,4.25,4.35]],
  bedroom:[[2.99,.76,-1.48],[4.49,4.96,4.24]],
  entry:[[2.31,.97,2.5],[5.81,4.6,6.56]],
  yard:[[0,0,4.12],[2.5,6.57,13.4]]
};
const lenses=['camera','decoy_camera'];
const tones={normal:0x32e5a1,suspicious:0xffb537,diverted:0xc28aff,blocked:0xff5854};
const SWING=700,OPEN=1.35,ROOM=2.2,TRIP=1350;
export function initScene(container,panelCanvas,onSelect,onFailure){
  const renderer=new T.WebGLRenderer({antialias:true,alpha:false,powerPreference:"low-power"});
  const canvas=renderer.domElement;
  canvas.setAttribute('aria-label','Interactive cutaway house. Drag to orbit, right-drag to pan, scroll to zoom.');
  container.prepend(canvas);
  const {scene,nodes,update,cut,swing,sun}=makeModel(panelCanvas);
  const camera=new T.PerspectiveCamera(37,1,.04,95);
  const orbit=new OrbitControls(camera,canvas);
  orbit.minDistance=.55;orbit.maxDistance=41;orbit.maxPolarAngle=Math.PI*.485;
  orbit.enableDamping=true;orbit.dampingFactor=.13;orbit.screenSpacePanning=true;
  const views={};
  for(const id of lenses){
    const c=new T.PerspectiveCamera(70,1,.08,35);
    c.position.copy(nodes.camera.position).add(V(.144,-.17,-.15));c.lookAt(-1.7,.89,.62);
    views[id]=c;
  }
  const markers={};
  // Where two labels would cover each other, the one named first stays.
  const labels={gateway:'Gateway',attacker:'Laptop',decoy_camera:'Decoy',lock:'Lock',camera:'Home camera',hub:'Hub',guest_phone:'Guest',owner_phone:'Phone',bulb:'Light',speaker:'Speaker',panel:'Status panel'};
  for(const [key,name] of Object.entries(labels)){
    const b=document.createElement('button');b.type='button';b.tabIndex=-1;b.className='marker';b.textContent=name;b.onclick=()=>onSelect(key);
    container.append(b);markers[key]=b;
  }
  let data,mode="house",selected="",moving=null,quick=false,night=false,roof=false,showNet=true,quality='auto',slow=false,frame=0,dirty=true,width=0,height=0,previous;
  let drawn=[],playing=false,door=null,doorTimer=0,angle=0,gone=false;
  let frameCount=0,mean=0,rendered=0;
  const effects=makeEffects(scene,nodes);
  const sky=scene.children.find(o=>o.isHemisphereLight),lights=[sky,sun];
  let daylight=lights.map(l=>l.intensity);
  renderer.shadowMap.type=T.PCFShadowMap;
  renderer.shadowMap.autoUpdate=false;
  const ray=new T.Raycaster(),mouse=new T.Vector2();
  let down;
  canvas.onpointerdown=e=>down=[e.clientX,e.clientY];
  canvas.onclick=e=>{
    if(mode!=='house'||!down||Math.hypot(e.clientX-down[0],e.clientY-down[1])>5)return;
    const r=canvas.getBoundingClientRect();
    mouse.set((e.clientX-r.left)/r.width*2-1,1-(e.clientY-r.top)/r.height*2);
    ray.setFromCamera(mouse,camera);
    const hit=ray.intersectObjects(Object.values(nodes).filter(o=>o.visible),true)[0];
    if(hit)onSelect(hit.object.parent.userData.key);
  };
  canvas.addEventListener('webglcontextlost',e=>{e.preventDefault();if(!gone)onFailure()});
  function invalidate(){if(gone)return;dirty=true;if(!frame)frame=requestAnimationFrame(paint)}
  function motion(){if(!frame)frame=requestAnimationFrame(paint)}
  orbit.addEventListener("start",()=>moving=null);
  orbit.addEventListener("change",invalidate);
  function go(key,instant=false){
    let coords=presets[key];
    if(!coords && nodes[key]){
      const t=nodes[key].position.clone();
      if(key==='camera'||key==='decoy_camera')t.y-=.14;
      const offsets={lock:[.59,.82,1.87],camera:[1.29,.14,-1.54],bulb:[1.57,1,1.7],
        speaker:[1,1.25,1],attacker:[1.8,1.6,2.2],gateway:[-1.54,1.33,.64],panel:[-.86,.94,.44],hub:[-1.35,1.16,.8],
        owner_phone:[.62,1,.66],guest_phone:[.73,.8,.59],decoy_camera:[.95,1.15,2.75]};
      // Far enough away to show the room around the device.
      coords=[t.toArray(),t.clone().add(V(...offsets[key]).multiplyScalar(ROOM)).toArray()];
    }
    if(!coords)return;
    const target=V(...coords[0]),dest=V(...coords[1]);
    const ratio=Math.max(.2,width/height);
    if(["home","front","door"].includes(key))dest.sub(target).multiplyScalar(ratio>1.7?.82:Math.max(.99,1.25/ratio)).add(target);
    if(instant||quick){
      moving=null;orbit.target.copy(target);camera.position.copy(dest);orbit.update();
    }else moving={at:performance.now(),first:camera.position.clone(),from:orbit.target.clone(),target,dest};
    invalidate();
  }
  function resize(){
    width=container.clientWidth;height=container.clientHeight;
    if(!height||!width)return;
    const low=quality==='low'||quality==='auto'&&slow&&mode==='house';
    renderer.setPixelRatio(low?.79:Math.min(devicePixelRatio,quality==='high'?1.8:1.23));
    renderer.setSize(width,height,false);renderer.shadowMap.enabled=!low;
    camera.aspect=width/height;camera.updateProjectionMatrix();
    invalidate();
  }
  const observer=new ResizeObserver(resize);
  observer.observe(container);
  function arc(keys){
    const pts=keys.map(key=>nodes[key].position.clone()),path=[];
    for(let i=1;i<pts.length;i++){
      const a=pts[i-1],b=pts[i];
      if(a.distanceTo(b)<.02)continue;
      const mid=a.clone().lerp(b,.5);mid.y+=Math.min(2.5,a.distanceTo(b)*.41);
      path.push(...new T.QuadraticBezierCurve3(a,mid,b).getPoints(25).slice(path.length?1:0));
    }
    return path;
  }
  function traffic(e){
    drawn=[];effects.play(null);
    invalidate();
    if(!e||e.stops.some(key=>!nodes[key]))return;
    const path=arc(e.stops);
    if(!path.length)return;
    drawn=e.stops;
    effects.play(e,path,tones[e.kind],e.asked&&nodes[e.asked]?arc(['gateway',e.asked]):null);
  }
  function scan(e){effects.scan(e&&nodes[e.from]?e:null,arc);invalidate()}
  function markerLayout(){
    const rects=[];
    const keys=Object.keys(markers).sort((a,b)=>Number(b===selected)-Number(a===selected));
    for(const key of keys){
      const b=markers[key],n=nodes[key];
      b.classList.toggle("disconnected",data.online[key]===false);
      const p=n.position.clone().project(camera);
      const x=(p.x+1)*width/2,y=(1-p.y)*height/2;
      const hidden=!n.visible||mode!=="house"||roof||p.z>1||p.z< -1||x<40||y<32||x>width-40||y>height-8||
        (key===selected&&camera.position.distanceTo(n.position)<3)||
        key!==selected&&(!showNet||rects.some(r=>Math.abs(r.x-x)<84&&Math.abs(r.y-y)<30));
      b.hidden=hidden;
      if(!hidden){
        b.style.transform='translate('+x+'px,'+y+'px) translate(-50%,-125%)';
        b.classList.toggle('active',key===selected);rects.push({x,y});
      }
    }
  }
  function feeds(){
    const split=mode==='compare',vertical=width<height*1.22;
    const w=split&&!vertical?Math.floor(width/2):width,h=split&&vertical?Math.floor(height/2):height;
    renderer.setScissorTest(true);
    const ids=split?lenses:[mode];
    ids.forEach((id,i)=>{
      const x=vertical?0:i*w,y=vertical?(ids.length-i-1)*h:0;
      renderer.setViewport(x,y,w,h);renderer.setScissor(x,y,w,h);
      if(!data.online[id]){renderer.setClearColor(0x0c1114);renderer.clear();return}
      const c=views[id];c.aspect=w/h;
      c.fov=T.MathUtils.radToDeg(2*Math.atan(.69/Math.min(1,c.aspect/1.2)));
      c.updateProjectionMatrix();cut(c.position,false,id);
      renderer.shadowMap.enabled=false;
      renderer.render(scene,c);
    });
    renderer.setScissorTest(false);renderer.setViewport(0,0,width,height);
  }
  function paint(now){
    frame=0;
    if(gone||!data||!height||document.hidden)return;
    if(door){
      const f=quick?1:Math.min(1,Math.max(0,(now-door.at)/SWING));
      angle=door.from+(door.to-door.from)*f*f*(3-2*f);swing(angle);
      if(f===1)door=null;
      renderer.shadowMap.needsUpdate=true;dirty=true;
    }
    if(moving){
      const f=Math.min(1,Math.max(0,(now-moving.at)/TRIP)),v=f*f*f*(f*(f*6-15)+10);
      camera.position.lerpVectors(moving.first,moving.dest,v);
      // Slightly upwards on the way, so a long trip goes over the house and not through it.
      camera.position.y+=Math.sin(Math.PI*v)*moving.first.distanceTo(moving.dest)*.07;
      orbit.target.lerpVectors(moving.from,moving.target,v);
      if(f>=1)moving=null;
      dirty=true;
    }
    if(mode==='house')orbit.update();
    if(!dirty&&!playing&&!moving)return;
    dirty=false;
    // While the visitor looks through a camera, an effect waits.
    playing=mode==='house'&&effects.step(now,quick,camera,showNet&&!roof);
    lights.forEach((l,i)=>l.intensity=daylight[i]*(mode==='house'?effects.light():1));
    if(mode==="house"){
      effects.show();cut(camera.position,roof,false);
      renderer.render(scene,camera);
    }else{effects.hide();feeds()}
    rendered++;
    markerLayout();
    const interval=now-previous;
    if(rendered>10&&interval>0&&interval<500){
      frameCount++;
      mean+= (interval-mean)/frameCount;
      if(mode==='house'&&quality==='auto'&&!slow&&frameCount>8&&mean>43){slow=true;resize()}
    }
    if(playing||moving||door||dirty)motion();
    // Only frames that follow each other tell how fast this machine is. A pause does not.
    previous=frame?now:undefined;
  }
  document.addEventListener("visibilitychange",invalidate);
  // For tests and measurements.
  function stats(){return {draws:renderer.info.render.calls,triangles:renderer.info.render.triangles,frames:rendered,
    meanInterval:mean,geometries:renderer.info.memory.geometries,textures:renderer.info.memory.textures,slow,
    drawn,angle,mode,looping:frame!==0,at:camera.position.toArray(),end:drawn.length?effects.end():null,effects:effects.stats(),
    where:key=>nodes[key].position.toArray()}}
  function relight(){update(data,night);daylight=lights.map(l=>l.intensity)}
  function sync(state){
    data=state;effects.block(state.attackerBlocked);relight();renderer.shadowMap.needsUpdate=true;invalidate();
  }
  function turnDoor(to){door={at:performance.now(),from:angle,to};invalidate()}
  // Opens the front door and shuts it again after this time.
  function openDoor(ms){
    clearTimeout(doorTimer);turnDoor(OPEN);
    doorTimer=setTimeout(()=>turnDoor(0),ms);
  }
  function view(type){
    mode=type;moving=null;orbit.enabled=type==="house";
    renderer.shadowMap.needsUpdate=true;resize();
  }
  resize();go("home",true);
  canvas.stats=stats;
  return {sync,go,view,traffic,scan,openDoor,select(k){if(k!==selected){selected=k;invalidate()}},
    options(opts){
      ({quick,night,roof,showNet,quality}=opts);
      if(data)relight();
      renderer.shadowMap.needsUpdate=true;resize();
    },
    dispose(){
      gone=true;clearTimeout(doorTimer);observer.disconnect();document.removeEventListener("visibilitychange",invalidate);
      cancelAnimationFrame(frame);orbit.dispose();
      scene.traverse(o=>{if(o.isInstancedMesh)o.dispose();o.geometry?.dispose();o.material?.map?.dispose();o.material?.dispose()});
      effects.dispose();sun.shadow.dispose();
      // Browsers allow only a few graphics contexts, so give this one back now.
      renderer.dispose();renderer.forceContextLoss();
      canvas.remove();Object.values(markers).forEach(b=>b.remove());frame=0;
    }};
}

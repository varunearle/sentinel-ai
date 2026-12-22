// The effects that show an attack in the 3D home: scan, diversion, fake key and block.
// Each one is started by a recorded event (see input.ts). It only draws, and decides nothing.
// They lie beside the house model and change nothing in it.
import * as T from 'three';

// On the way through, a signal stays at the gateway for a moment: there it is checked.
const TRAVEL=1700,CHECK=[.42,.6],SHIELD=1.25,SHARDS=34;
const LENGTH={impact:1250,arrive:1100,back:2500,refuse:1200,scan:3000};
const DEFENCE=0x5cf2d6,REFUSED=0xff5854,DECOY=0xc28aff,SCAN=0xffb537,GOLD=0xffd36b;
const V=(...p)=>new T.Vector3(...p);
const clamp=x=>Math.min(1,Math.max(0,x));
const ease=x=>{const t=clamp(x);return t*t*(3-2*t)};
const out=x=>1-(1-clamp(x))**3;

const over={transparent:true,depthTest:false,depthWrite:false};
const shader=(uniforms,vertexShader,fragmentShader,more={})=>new T.ShaderMaterial({...over,...more,
  uniforms:Object.fromEntries(Object.entries(uniforms).map(([k,value])=>[k,{value}])),vertexShader,
  fragmentShader:fragmentShader.replace(/}\s*$/,'\n#include <colorspace_fragment>\n}')});

function picture(paint){
  const c=document.createElement('canvas');c.width=c.height=128;paint(c.getContext('2d'));
  const t=new T.CanvasTexture(c);t.colorSpace=T.SRGBColorSpace;return t;
}
const glowPicture=()=>picture(p=>{
  const g=p.createRadialGradient(64,64,0,64,64,64);
  g.addColorStop(0,'rgba(255,255,255,1)');g.addColorStop(.22,'rgba(255,255,255,.55)');g.addColorStop(1,'rgba(255,255,255,0)');
  p.fillStyle=g;p.fillRect(0,0,128,128);
});

// The path keeps the same width on the screen, near and far.
function pathMaterial(ghost){
  return shader({tone:new T.Color(),head:0,stop:1,size:1,shift:0,comet:0,fade:1},
    `attribute vec3 middle;varying float u;
    void main(){u=uv.x;vec4 c=viewMatrix*vec4(middle,1.);
      gl_Position=projectionMatrix*(c+vec4(normalize(normalMatrix*normal)*${ghost?'.0019':'.0031'}*-c.z,0.));}`,
    `uniform vec3 tone;uniform float head,stop,size,shift,comet,fade;varying float u;
    void main(){
      if(u>stop)discard;
      float dash=smoothstep(.30,.42,abs(fract(u*size*2.6-shift)-.5)*2.);
      ${ghost?'gl_FragColor=vec4(tone,dash*.7*fade);':`
      float passed=step(u,head),near=exp(-(head-u)*9.)*passed*comet;
      gl_FragColor=vec4(mix(tone,vec3(1.),near*.55),max(mix(.13,.8,passed)*dash,near)*fade);`}
    }`);
}
function pathGeometry(line){
  const g=new T.TubeGeometry(line,96,1,6,false),n=g.attributes.normal,p=g.attributes.position,m=new Float32Array(p.count*3);
  for(let i=0;i<p.count;i++)for(let k=0;k<3;k++)m[i*3+k]=p.array[i*3+k]-n.array[i*3+k];
  g.setAttribute('middle',new T.BufferAttribute(m,3));
  return g;
}

export function makeEffects(scene,nodes){
  const all=new T.Group();scene.add(all);
  const add=(o,order)=>{o.renderOrder=order;o.frustumCulled=false;o.visible=false;all.add(o);return o};
  const mesh=(g,m,order)=>add(new T.Mesh(g,m),order);
  const soft=glowPicture();
  const halo=(order=7)=>add(new T.Sprite(new T.SpriteMaterial({...over,map:soft,blending:T.AdditiveBlending})),order);
  const place=(o,at,size,tone,alpha)=>{o.position.copy(at);o.scale.setScalar(size);o.material.color.set(tone);o.material.opacity=alpha;o.visible=alpha>.004};

  const path=mesh(new T.BufferGeometry(),pathMaterial(false),8);
  const ghost=mesh(new T.BufferGeometry(),pathMaterial(true),7);
  const signal=halo(9),spot=halo(6),flash=halo(9);
  const ringGeometry=new T.RingGeometry(.93,1,56);
  const ring=order=>mesh(ringGeometry,new T.MeshBasicMaterial({...over,side:T.DoubleSide}),order);
  const rings=[ring(7),ring(7)],gateRing=ring(10),gateLight=halo(6),gate=nodes.gateway.position;
  // One line from the gateway to each device, for the scan.
  const fans=new Map(Object.keys(nodes).map(k=>[k,mesh(new T.BufferGeometry(),pathMaterial(false),7)]));
  const entry=mesh(new T.BufferGeometry(),pathMaterial(false),8);

  // The shield stands at the gateway and faces the side the request came from.
  const shield=mesh(new T.SphereGeometry(1,40,28),shader({tone:new T.Color(DEFENCE),axis:V(0,0,1),a:V(1,0,0),b:V(0,1,0),up:0,wave:-1,hot:0},
    `varying vec3 n;varying vec3 w;void main(){n=normalize(position);vec4 p=modelMatrix*vec4(position,1.);w=normalize(cameraPosition-p.xyz);gl_Position=projectionMatrix*viewMatrix*p;}`,
    `uniform vec3 tone,axis,a,b;uniform float up,wave,hot;varying vec3 n;varying vec3 w;
    float cell(vec2 p){vec2 s=vec2(1.,1.732);vec2 x=mod(p,s)-s*.5,y=mod(p-s*.5,s)-s*.5;vec2 q=abs(dot(x,x)<dot(y,y)?x:y);return max(q.x,dot(q,s*.5));}
    void main(){
      float d=dot(n,axis),r=acos(clamp(d,-1.,1.));
      float open=smoothstep(1.32*up,1.32*up-.22,r);
      float edge=smoothstep(.40,.49,cell(vec2(dot(n,a),dot(n,b))*5.2));
      float rim=smoothstep(.2,.0,abs(r-1.25*up)),side=pow(1.-abs(dot(n,w)),2.);
      float ripple=exp(-pow((r-wave)*7.,2.))*hot;
      float light=.16+edge*.55+rim*.7+side*.22+ripple*.9+hot*exp(-r*5.);
      gl_FragColor=vec4(mix(tone,vec3(1.,.93,.88),clamp(ripple*.6+hot*exp(-r*6.),0.,1.)),clamp(light,0.,1.)*open);
    }`,{side:T.FrontSide}),10);
  shield.scale.setScalar(SHIELD);

  const shards=add(new T.InstancedMesh(new T.TetrahedronGeometry(.12),new T.MeshBasicMaterial({...over,color:REFUSED}),SHARDS),11);
  const flying=Array.from({length:SHARDS},(_,i)=>{
    // Fixed directions, so every block looks the same.
    const t=i*2.39996,z=1-2*(i+.5)/SHARDS,r=Math.sqrt(1-z*z);
    return {to:V(Math.cos(t)*r,Math.sin(t)*r,z),speed:1+(i*7%10)/7,turn:1+i%5};
  });

  const key=new T.Group();
  {
    const gold=new T.MeshBasicMaterial({...over,color:GOLD}),part=(g,x,y)=>{const m=new T.Mesh(g,gold);m.position.set(x,y,0);m.renderOrder=12;m.frustumCulled=false;key.add(m)};
    part(new T.TorusGeometry(.26,.085,10,26),-.42,0);part(new T.BoxGeometry(.92,.13,.08),.28,0);
    part(new T.BoxGeometry(.11,.25,.08),.45,-.16);part(new T.BoxGeometry(.11,.2,.08),.66,-.14);
    key.visible=false;all.add(key);
  }
  const keyGlow=halo(11);

  const floor=mesh(new T.PlaneGeometry(1,1),shader({tone:new T.Color(SCAN),at:0,fade:0},
    `varying vec2 p;void main(){p=(uv-.5)*2.;gl_Position=projectionMatrix*modelViewMatrix*vec4(position,1.);}`,
    `uniform vec3 tone;uniform float at,fade;varying vec2 p;
    void main(){float r=length(p),line=exp(-pow((r-at)*46.,2.)),trail=smoothstep(at-.32,at,r)*step(r,at)*.2;
      gl_FragColor=vec4(tone,(line*.85+trail)*fade*smoothstep(1.,.8,r));}`),5);
  floor.rotation.x=-Math.PI/2;floor.scale.setScalar(30);
  const found=new Map(Object.keys(nodes).map(k=>[k,[halo(6),ring(7)]]));

  // The laptop's screen, once its requests are blocked.
  const screen=new T.Group();
  {
    const face=new T.Mesh(new T.PlaneGeometry(.86,.49),new T.MeshBasicMaterial({transparent:true,map:picture(p=>{
      p.fillStyle='#07090b';p.fillRect(0,0,128,128);p.translate(64,64);p.scale(.57,1);
      p.strokeStyle='#ff5854';p.lineWidth=9;p.beginPath();p.arc(0,0,34,0,7);p.moveTo(-24,-24);p.lineTo(24,24);p.stroke();
    })}));
    const tilt=new T.Group();tilt.position.set(0,.292,-.35);tilt.rotation.x=-.22;face.position.z=.031;tilt.add(face);
    screen.add(tilt);screen.position.copy(nodes.attacker.position);screen.rotation.copy(nodes.attacker.rotation);
    screen.visible=false;all.add(screen);
    screen.face=face;
  }

  // The same sign above it, for when the whole house is in view.
  const sign=add(new T.Sprite(new T.SpriteMaterial({...over,map:picture(p=>{
    p.fillStyle='#07090b';p.beginPath();p.arc(64,64,60,0,7);p.fill();
    p.strokeStyle='#ff5854';p.lineWidth=13;p.beginPath();p.arc(64,64,46,0,7);p.moveTo(33,33);p.lineTo(95,95);p.stroke();
  })})),12);
  let run=null,line=null,scan=null,blocked=false,dark=0,dim=0,last=0,playing=false;

  const newLine=points=>new T.CatmullRomCurve3(points);
  function play(route,points,tone,askedPoints){
    path.geometry.dispose();ghost.geometry.dispose();run=line=null;path.geometry=new T.BufferGeometry();ghost.geometry=new T.BufferGeometry();
    if(!route||!points)return;
    line=newLine(points);
    const long=line.getLength(),stopped=route.kind==='blocked',end=line.getPointAt(1);
    let stop=1;
    if(stopped)for(let i=100;i>0;i--){if(line.getPointAt(i/100).distanceTo(end)>=SHIELD){stop=i/100;break}}
    let through=null;
    if(!stopped&&route.stops.includes('gateway')){
      const near=i=>line.getPointAt(i/100).distanceTo(gate);
      let best=0;for(let i=1;i<=100;i++)if(near(i)<near(best))best=i;
      through=best/100;
    }
    path.geometry=pathGeometry(line);
    const u=path.material.uniforms;u.tone.value.set(tone);u.size.value=long;u.stop.value=stop;
    if(askedPoints){
      const l=newLine(askedPoints);ghost.geometry=pathGeometry(l);
      ghost.material.uniforms.tone.value.set(0xc9d6de);ghost.material.uniforms.size.value=l.getLength();
    }
    if(stopped){
      const axis=line.getPointAt(stop).sub(end).normalize(),a=V(0,1,0).cross(axis).normalize(),s=shield.material.uniforms;
      shield.position.copy(end);s.axis.value.copy(axis);s.a.value.copy(a);s.b.value.copy(axis).cross(a);
    }
    const more=stopped?LENGTH.impact:route.key==='taken'?LENGTH.back:route.key==='refused'?LENGTH.refuse:route.kind==='diverted'?LENGTH.arrive:0;
    run={at:null,route,tone,stop,stopped,end,through,asked:!!askedPoints,length:TRAVEL+more};
  }
  function setLine(m,points){
    m.geometry.dispose();m.geometry=new T.BufferGeometry();
    if(!points)return;
    const l=newLine(points);m.geometry=pathGeometry(l);m.material.uniforms.tone.value.set(SCAN);m.material.uniforms.size.value=l.getLength();
  }
  /** `arc` gives the points of a line between two places. */
  function startScan(next,arc){
    scan=next?{...next,at:null}:null;
    setLine(entry,scan&&arc([scan.from,'gateway']));
    for(const [k,m] of fans)setLine(m,scan?.reached.includes(k)?arc(['gateway',k]):null);
  }
  /** A ring at the gateway when a signal comes in. */
  function pulse(since,tone,camera,strong=1){
    const g=clamp(since/750);
    gateRing.visible=g>0&&g<1;gateRing.position.copy(gate);gateRing.quaternion.copy(camera.quaternion);gateRing.scale.setScalar(.25+out(g)*.85*strong);
    gateRing.material.color.set(tone);gateRing.material.opacity=(1-g)*strong;
    place(gateLight,gate,1.5*strong,tone,g>0?.75*(1-g)*strong:0);
  }

  function showKey(at,camera,alpha,lean=0){
    const far=camera.position.distanceTo(at),size=Math.max(.2,far*.043);
    key.visible=alpha>.01;key.position.copy(at);key.quaternion.copy(camera.quaternion);key.rotateZ(.5+lean);key.scale.setScalar(size);
    key.children[0].material.opacity=alpha;
    place(keyGlow,at,size*3.4,GOLD,.5*alpha);
  }

  function drawRoute(now,quick,camera){
    const {route,tone,stop,stopped,end,length}=run;
    run.at??=now;
    const t=quick?length:Math.min(length,now-run.at),after=t-TRAVEL,moving=t<TRAVEL,rest=t>=length;
    const part=Math.min(1,t/TRAVEL),through=run.through,[inAt,outAt]=CHECK,passes=through>.02&&through<.98;
    const f=!passes?part*stop:part<inAt?part/inAt*through:part<outAt?through:through+(part-outAt)/(1-outAt)*(1-through);
    const u=path.material.uniforms,quiet=route.kind==='normal';
    if(through!==null&&!rest)pulse(t-TRAVEL*(passes?inAt:1),tone,camera,quiet?.6:1);
    path.visible=true;u.head.value=f;u.comet.value=moving?1:0;u.shift.value=t*.0011;u.fade.value=quiet?.5:1;
    const here=line.getPointAt(f),far=camera.position.distanceTo(here);
    const carries=route.key==='refused'||route.key==='stopped';
    if(moving){
      place(signal,here,Math.max(.3,far*.055)*(quiet?.65:1),tone,1);
      if(carries)showKey(here,camera,1);
    }
    if(run.asked){
      // Where the request wanted to go. The gateway did not send it there.
      ghost.visible=true;ghost.material.uniforms.fade.value=ease((t-TRAVEL*.3)/400);
    }
    if(stopped){
      const s=shield.material.uniforms;
      shield.visible=true;s.up.value=out((t-450)/420);
      s.hot.value=after<0||rest?0:(1-clamp(after/1100));s.wave.value=after<0?-1:after/520;
      if(after>=0&&!rest){
        const hit=line.getPointAt(stop),g=clamp(after/1100),m=new T.Matrix4(),q=new T.Quaternion(),axis=s.axis.value;
        shards.visible=true;shards.material.opacity=1-g*g;
        flying.forEach(({to,speed,turn},i)=>{
          const p=hit.clone().addScaledVector(to,out(g)*speed).addScaledVector(axis,out(g)*speed*.9);p.y-=g*g*1.3;
          q.setFromAxisAngle(to,g*turn*4);m.compose(p,q,V(1,1,1).multiplyScalar(1.25-g*.8));shards.setMatrixAt(i,m);
        });
        shards.instanceMatrix.needsUpdate=true;
        place(flash,hit,4*(.5+out(after/300)),REFUSED,.95*(1-clamp(after/520)));
        if(carries)showKey(hit.clone().addScaledVector(axis,out(g)*.8).add(V(0,-g*g*1.5,0)),camera,1-g,g*5);
      }
      return rest;
    }
    if(route.kind==='diverted'){
      const g=clamp(after/LENGTH.arrive);
      place(spot,end,3.1,DECOY,after<0?0:.34+.5*(1-g));
      if(after>=0)rings.forEach((r,i)=>{
        const k=clamp((after-i*230)/850);
        r.visible=k>0&&k<1;r.position.set(end.x,.07,end.z);r.rotation.x=-Math.PI/2;r.scale.setScalar(.5+out(k)*1.9);
        r.material.color.set(DECOY);r.material.opacity=.9*(1-k);
      });
    }
    if(route.key==='taken'&&after>=0&&!rest){
      // First it rises out of the decoy, then it goes back the way the request came.
      const b=clamp((after-750)/(LENGTH.back-950)),up=out(after/500)*(1-ease(b*4))*.45;
      showKey(line.getPointAt(1-ease(b)).add(V(0,up,0)),camera,Math.min(clamp(after/200),1-clamp((after-LENGTH.back+200)/200)));
    }
    if(route.key==='refused'&&after>=0){
      const g=clamp(after/LENGTH.refuse);
      place(spot,end,1.5,REFUSED,rest?.32:.95*(1-g)+.32*g);
      const r=rings[0];r.visible=g<1;r.position.copy(end);r.quaternion.copy(camera.quaternion);r.scale.setScalar(.25+out(g)*1.1);
      r.material.color.set(REFUSED);r.material.opacity=1-g;
      if(!rest)showKey(end.clone().add(V(Math.sin(g*42)*.09*(1-g),.1-g*g*.9,.25)),camera,1-ease((g-.35)/.65),-g*2.2);
    }
    return rest;
  }

  function drawScan(now,quick,camera){
    scan.at??=now;
    const t=quick?LENGTH.scan:Math.min(LENGTH.scan,now-scan.at),rest=t>=LENGTH.scan;
    // Every request of the scan goes to the gateway first, and from there to the device.
    const s=floor.material.uniforms,g=(t-700)/2000,shift=t*.0011;
    const draw=(m,head)=>{const u=m.material.uniforms;m.visible=head>0;u.head.value=clamp(head);u.comet.value=head<1?1:0;u.shift.value=shift;u.fade.value=.9};
    draw(entry,Math.max(.001,t/700));if(!rest)pulse(t-700,SCAN,camera);
    floor.visible=g>0&&g<1;floor.position.set(gate.x,.09,gate.z);s.at.value=out(g)*.93;s.fade.value=1-clamp((g-.6)/.4);
    // In the order in which the gateway recorded them.
    const seen=scan.reached.filter(k=>nodes[k]?.visible);
    seen.forEach((k,i)=>{
      const start=750+i*(1150/Math.max(1,seen.length)),[light,r]=found.get(k),h=clamp((t-start-450)/600),at=nodes[k].position;
      draw(fans.get(k),(t-start)/450);
      place(light,at,1.5,SCAN,h===0?0:.3+.65*(1-h));
      r.visible=h>0&&h<1;r.position.copy(at);r.quaternion.copy(camera.quaternion);r.scale.setScalar(.2+out(h)*.75);
      r.material.color.set(SCAN);r.material.opacity=1-h;
    });
    return rest;
  }

  /** Draws this moment. True while something still moves. */
  function step(now,quick,camera,shown){
    const passed=Math.min(80,Math.max(0,now-last));last=now;
    all.children.forEach(o=>o.visible=false);
    let busy=false;
    // A request of the scan is already in its picture. A later one takes over.
    const scanning=!!scan&&!(run&&run.route.event>scan.last),routing=!!run&&!scanning;
    if(shown&&scanning)busy=!drawScan(now,quick,camera)||busy;
    if(shown&&routing)busy=!drawRoute(now,quick,camera)||busy;
    const attack=busy&&(scanning||run.route.kind!=='normal');
    // The laptop goes dark after the signal was seen, not before.
    const darkTo=blocked&&(dark>0||!(busy&&routing&&now-run.at<TRAVEL+200))?1:0,dimTo=attack?1:0;
    const near=(v,to,ms)=>quick?to:Math.abs(to-v)<=passed/ms?to:v+Math.sign(to-v)*passed/ms;
    dark=near(dark,darkTo,350);dim=near(dim,dimTo,600);
    screen.visible=dark>0&&nodes.attacker.visible;screen.face.material.opacity=dark;
    const far=camera.position.distanceTo(screen.position);
    sign.visible=screen.visible&&far>9;sign.material.opacity=dark;sign.scale.setScalar(far*.034*(1.6-.6*out(dark)));
    sign.position.copy(screen.position);sign.position.y+=far*.062;
    playing=busy||dark!==darkTo||dim!==dimTo;
    return playing;
  }
  return {play,scan:startScan,step,
    block(on){blocked=on},
    hide(){all.visible=false},show(){all.visible=true},
    /** 1 is the normal light. */
    light:()=>1-.42*ease(dim),
    end:()=>line?line.getPointAt(1).toArray():null,
    stats:()=>({playing,shield:shield.visible,key:key.visible,ghost:ghost.visible,scan:entry.visible,gate:gateRing.visible,dark:screen.visible,
      found:[...found].filter(([,[light]])=>light.visible).map(([k])=>k),light:1-.42*ease(dim)}),
    dispose(){soft.dispose();screen.face.material.map.dispose();sign.material.map.dispose()}};
}

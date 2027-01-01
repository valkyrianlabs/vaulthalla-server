// The light over the header's art, for LivingGate: what it is like in each state, and the shader that draws it. Pure except for
// the strings: see gateLight.test.ts.
import type { HealthState } from '../../../components/ui/healthState.ts'

export interface Light {
  // The design token whose colour the ring takes.
  token: '--accent' | '--warn' | '--danger' | '--unknown'
  // Seconds from one pulse of the ring to the next.
  pulse: number
  // How much of the ring's own cyan gives way to the token's colour.
  tint: number
  // How fast aurora, mist and water move: 1 when all is well.
  pace: number
  // Nothing moves.
  still: boolean
}

const CALM: Light = { token: '--accent', pulse: 6, tint: 0, pace: 1, still: false }
const LIGHT: Record<HealthState, Light> = {
  healthy: CALM,
  idle: CALM,
  warning: { token: '--warn', pulse: 9, tint: 0.85, pace: 0.6, still: false },
  critical: { token: '--danger', pulse: 11, tint: 0.95, pace: 0.45, still: false },
  unknown: { token: '--unknown', pulse: 12, tint: 0.7, pace: 0.4, still: false },
}

// `reachable`: a server that doesn't answer has no pulse.
export const lightOf = (state: HealthState | null, reachable: boolean): Light => {
  const light = state ? LIGHT[state] : CALM
  return reachable ? light : { ...LIGHT.unknown, still: true }
}

// "#22d3ee" as three numbers from 0 to 1.
export const rgbOf = (hex: string): [number, number, number] | null => {
  const m = /^\s*#([0-9a-f]{2})([0-9a-f]{2})([0-9a-f]{2})\s*$/i.exec(hex)
  return m && [Number.parseInt(m[1], 16) / 255, Number.parseInt(m[2], 16) / 255, Number.parseInt(m[3], 16) / 255]
}

// What the scene is lit with, whatever the state: uniform and token.
export const SCENE = [
  ['cool', '--ok'],
  ['deep', '--series-2'],
  ['pale', '--fg-muted'],
  ['warm', '--warn'],
] as const

// Drawing at most this often is enough for light that drifts.
export const FRAME_MS = 1000 / 30

export const VERTEX = `attribute vec2 p;varying vec2 v;void main(){v=vec2(p.x*.5+.5,.5-p.y*.5);gl_Position=vec4(p,0.,1.);}`

// Light only, laid over the picture with ordinary transparency. v is the place in the picture, 0,0 at its top left. The ring's
// place and size are the picture's (midnight-gate.webp, 1440 x 480).
export const FRAGMENT = `precision mediump float;
varying vec2 v;
uniform sampler2D art;
uniform highp float time;
uniform float beat,tint,awake;
uniform vec3 tone,cool,deep,pale,warm;
float hash(vec2 p){p=fract(p*vec2(.1031,.1030));p+=dot(p,p.yx+33.33);return fract((p.x+p.y)*p.x);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);f=f*f*(3.-2.*f);
return mix(mix(hash(i),hash(i+vec2(1.,0.)),f.x),mix(hash(i+vec2(0.,1.)),hash(i+vec2(1.,1.)),f.x),f.y);}
float drift(vec2 p){return noise(p)*.65+noise(p*2.1+7.3)*.35;}
void main(){
  vec3 a=texture2D(art,v).rgb;
  float lum=dot(a,vec3(.3,.6,.1));
  vec2 q=vec2(v.x*3.,v.y);
  float t=time;
  vec4 o=vec4(0.);
  // Aurora: curtains high in the sky, behind the towers.
  float sky=smoothstep(.52,.04,v.y)*smoothstep(.2,.52,v.x)*(1.-smoothstep(.62,.74,v.x))*smoothstep(.42,.12,a.r);
  float fold=drift(vec2(q.x*1.7+t*.05,t*.035));
  float curtain=smoothstep(.3,1.,drift(vec2(q.x*3.6+fold*3.+v.y*1.6+t*.05,v.y*.7-t*.03)))*smoothstep(-.1,.32,v.y+fold*.22);
  vec3 veil=mix(cool,deep,clamp(.75-v.y*2.4+(fold-.5)*.9,0.,1.));
  o+=vec4(veil,.3)*(curtain*sky*.62);
  // Mist: banks that drift along the ground in front of the bridge.
  float low=smoothstep(.55,.95,v.y)*smoothstep(.05,.3,v.x);
  float bank=smoothstep(.42,.85,drift(vec2(q.x*2.2-t*.045,v.y*4.+t*.012)));
  o+=vec4(pale*.85,1.)*(bank*low*.26);
  // Water: brighter threads run down the falls that are painted there.
  float falls=smoothstep(.66,.7,v.x)*(1.-smoothstep(.83,.86,v.x))*smoothstep(.62,.68,v.y)*smoothstep(.3,.62,lum);
  o+=vec4(mix(pale,vec3(1.),.4),1.)*(smoothstep(.5,.95,noise(vec2(q.x*46.,v.y*9.-t*1.5)))*falls*.42);
  // Lamps: the warm windows breathe, each on its own.
  float lamp=smoothstep(.16,.42,a.r-a.b);
  o+=vec4(warm,1.)*(lamp*.38*smoothstep(.35,.9,noise(vec2(floor(q.x*42.)+t*.55,floor(v.y*42.)))));
  // The gate: its ring takes the state's colour and swells with the pulse, a glint travels around it, the keyhole answers.
  vec2 c=q-vec2(.7805*3.,.461);
  float r=length(c),d=abs(r-.193);
  float line=smoothstep(.02,.004,d),halo=exp(-d*20.);
  float turn=fract(atan(c.y,c.x)/6.28318-t*.045);
  float glint=pow(turn,14.)*awake;
  float gem=exp(-max(abs(c.x)+abs(c.y)-.035,0.)*26.);
  vec3 bright=mix(tone,vec3(1.),.18);
  float ring=line*(tint*.8+beat*.3)+halo*(.1+beat*.34);
  o+=vec4(bright,1.)*ring;
  o+=vec4(mix(bright,vec3(1.),.5),1.)*(glint*(line*.8+halo*.25));
  o+=vec4(bright,1.)*(gem*(tint*.55+beat*.32));
  float m=max(o.a,1.);
  gl_FragColor=o/m;
}`

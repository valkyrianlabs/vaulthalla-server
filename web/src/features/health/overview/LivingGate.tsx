'use client'

// The header's art, alive: slow aurora, drifting mist, running water, breathing lamps and a gate whose ring follows the server's
// state. WebGL, no library, a chunk of its own that is loaded once the page stands. It is light over the picture and nothing
// else: without WebGL (or with one that isn't on a graphics card) the picture is simply still.
//
// What keeps it cheap: a canvas no larger than the art and never finer than one pixel per CSS pixel, at most 30 pictures a second,
// and none at all while the page scrolls, while the tab is hidden or the window isn't the one in use, once the header has folded, for a server that doesn't answer or
// when motion is reduced (then it draws one).

import { useEffect, useRef } from 'react'
import type { HealthState } from '@/components/ui/healthState'
import { FRAGMENT, FRAME_MS, SCENE, VERTEX, lightOf, rgbOf, type Light } from '@/features/health/overview/gateLight'

const SCROLL_REST_MS = 160

interface Gate {
  show: (light: Light) => void
  end: () => void
}

const start = (host: HTMLElement, src: string, first: Light): Gate | null => {
  const canvas = document.createElement('canvas')
  const gl = canvas.getContext('webgl', { alpha: true, premultipliedAlpha: true, antialias: false, depth: false, stencil: false, powerPreference: 'low-power', failIfMajorPerformanceCaveat: true })
  if (!gl) return null
  const program = gl.createProgram()
  for (const [type, source] of [
    [gl.VERTEX_SHADER, VERTEX],
    [gl.FRAGMENT_SHADER, FRAGMENT],
  ] as const) {
    const shader = gl.createShader(type)
    if (!shader) return null
    gl.shaderSource(shader, source)
    gl.compileShader(shader)
    gl.attachShader(program, shader)
  }
  gl.linkProgram(program)
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null
  gl.useProgram(program)
  // One triangle that covers the canvas.
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer())
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW)
  const corner = gl.getAttribLocation(program, 'p')
  gl.enableVertexAttribArray(corner)
  gl.vertexAttribPointer(corner, 2, gl.FLOAT, false, 0, 0)
  const at = (name: string) => gl.getUniformLocation(program, name)
  const [uTime, uBeat, uTint, uAwake, uTone] = [at('time'), at('beat'), at('tint'), at('awake'), at('tone')]

  canvas.className = 'absolute inset-0 h-full w-full opacity-0 transition-opacity duration-1000 ease-enter'
  host.append(canvas)

  const motion = window.matchMedia('(prefers-reduced-motion: reduce)')
  const colours = getComputedStyle(document.documentElement)
  const colourOf = (token: string): [number, number, number] => rgbOf(colours.getPropertyValue(token)) ?? [0.5, 0.5, 0.5]

  for (const [name, token] of SCENE) gl.uniform3f(at(name), ...colourOf(token))

  let light = first
  // What is on the canvas now moves towards `light`: a change of state is a slow turn, not a cut.
  const now = { tone: [...colourOf(first.token)], tint: first.tint, pace: first.pace, awake: first.still ? 0 : 1 }
  // Its own clocks: they stand while nothing is drawn, so nothing jumps afterwards.
  let [time, phase] = [40, 0]
  let [frame, last, lost, ready] = [0, 0, false, false]
  let resting: ReturnType<typeof setTimeout> | undefined

  const draw = () => {
    gl.uniform1f(uTime, time)
    // A quick rise and a long fall, like a breath held.
    gl.uniform1f(uBeat, light.still || motion.matches ? 0.35 : Math.pow(0.5 + 0.5 * Math.sin(phase * Math.PI * 2), 2.2))
    gl.uniform1f(uTint, now.tint)
    gl.uniform1f(uAwake, now.awake)
    gl.uniform3f(uTone, now.tone[0], now.tone[1], now.tone[2])
    gl.drawArrays(gl.TRIANGLES, 0, 3)
  }
  const settle = (share: number) => {
    const to = colourOf(light.token)
    now.tone = now.tone.map((v, i) => v + (to[i] - v) * share)
    now.tint += (light.tint - now.tint) * share
    now.pace += (light.pace - now.pace) * share
    now.awake += ((light.still ? 0 : 1) - now.awake) * share
  }
  const folded = () => Number(host.closest<HTMLElement>('header')?.style.getPropertyValue('--p') ?? 0) >= 1
  // A window beside the one somebody works in is visible, and nobody looks at its header.
  const seen = () => !document.hidden && document.hasFocus()
  const may = () => ready && !lost && seen() && !motion.matches && !light.still && resting === undefined && !folded()
  const tick = (moment: number) => {
    frame = 0
    if (!may()) return halt()
    frame = requestAnimationFrame(tick)
    if (moment - last < FRAME_MS - 4) return
    const dt = Math.min(0.1, (moment - last) / 1000)
    last = moment
    settle(1 - Math.exp(-dt * 1.6))
    time += dt * now.pace
    phase = (phase + dt / light.pulse) % 1
    draw()
  }
  const halt = () => {
    cancelAnimationFrame(frame)
    frame = 0
    host.dataset.living = 'still'
  }
  const run = () => {
    if (frame || !may()) return
    last = performance.now()
    host.dataset.living = 'running'
    frame = requestAnimationFrame(tick)
  }
  // One picture of how things are, without motion.
  const pose = () => {
    if (!ready || lost) return
    halt()
    settle(1)
    draw()
  }
  const follow = () => (motion.matches || light.still ? pose() : run())

  const onScroll = () => {
    if (frame) halt()
    clearTimeout(resting)
    resting = setTimeout(() => {
      resting = undefined
      follow()
    }, SCROLL_REST_MS)
  }
  const size = () => {
    const scale = Math.min(1, window.devicePixelRatio || 1)
    canvas.width = Math.max(1, Math.round(host.clientWidth * scale))
    canvas.height = Math.max(1, Math.round(host.clientHeight * scale))
    gl.viewport(0, 0, canvas.width, canvas.height)
    if (ready && !lost && !frame) draw()
  }
  const resized = new ResizeObserver(size)
  resized.observe(host)
  const onLost = () => {
    lost = true
    halt()
    canvas.remove()
    delete host.dataset.living
  }
  const onSeen = () => (seen() ? follow() : halt())
  canvas.addEventListener('webglcontextlost', onLost)
  window.addEventListener('scroll', onScroll, { passive: true })
  document.addEventListener('visibilitychange', onSeen)
  window.addEventListener('blur', onSeen)
  window.addEventListener('focus', onSeen)
  motion.addEventListener('change', follow)

  const image = new Image()
  image.decoding = 'async'
  image.src = src
  let gone = false
  void image.decode().then(
    () => {
      if (gone || lost) return
      gl.bindTexture(gl.TEXTURE_2D, gl.createTexture())
      for (const [key, value] of [
        [gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE],
        [gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE],
        [gl.TEXTURE_MIN_FILTER, gl.LINEAR],
        [gl.TEXTURE_MAG_FILTER, gl.LINEAR],
      ])
        gl.texParameteri(gl.TEXTURE_2D, key, value)
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGB, gl.RGB, gl.UNSIGNED_BYTE, image)
      ready = true
      size()
      settle(1)
      draw()
      canvas.style.opacity = '1'
      follow()
    },
    () => undefined,
  )

  return {
    show: next => {
      light = next
      follow()
    },
    end: () => {
      gone = true
      halt()
      clearTimeout(resting)
      resized.disconnect()
      canvas.removeEventListener('webglcontextlost', onLost)
      window.removeEventListener('scroll', onScroll)
      document.removeEventListener('visibilitychange', onSeen)
      window.removeEventListener('blur', onSeen)
      window.removeEventListener('focus', onSeen)
      motion.removeEventListener('change', follow)
      gl.getExtension('WEBGL_lose_context')?.loseContext()
      canvas.remove()
      delete host.dataset.living
    },
  }
}

export default function LivingGate({ src, state, reachable }: { src: string; state: HealthState | null; reachable: boolean }) {
  const host = useRef<HTMLDivElement>(null)
  const gate = useRef<Gate | null>(null)
  const light = lightOf(state, reachable)
  const wanted = useRef(light)
  useEffect(() => {
    wanted.current = light
    gate.current?.show(light)
    // A light is one of a few: its token and whether it moves tell them apart.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [light.token, light.still])
  useEffect(() => {
    if (!host.current) return
    gate.current = start(host.current, src, wanted.current)
    return () => {
      gate.current?.end()
      gate.current = null
    }
  }, [src])
  return <div ref={host} data-testid="living-gate" className="absolute inset-0" />
}

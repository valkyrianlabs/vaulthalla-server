import type { WebSocketCommandMap } from '@/util/webSocketCommands'
import { getWebsocketUrl } from '@/util/getUrl'
import { WsError, wsErrorFromMessage } from '@/lib/ws/errors'
import { randomId } from '@/lib/randomId'
import { WS_CONTRACT_DEFAULT_TIMEOUT_MS, WS_CONTRACT_TIMEOUTS } from '@/util/generated/wsContract'

export type Command = keyof WebSocketCommandMap
export type Payload<C extends Command> = WebSocketCommandMap[C]['payload']
export type Response<C extends Command> = WebSocketCommandMap[C]['response']

export type ConnectionStatus = 'idle' | 'connecting' | 'open' | 'reconnecting' | 'closed'

export interface SendOptions {
  timeoutMs?: number
  signal?: AbortSignal
}

interface Pending {
  command: Command
  resolve: (data: unknown) => void
  reject: (error: WsError) => void
  timer: ReturnType<typeof setTimeout>
  cleanup: () => void
}

interface WsClientOptions {
  path: string
  // Supplies the envelope access token for a command ('' when none); called per send.
  token?: (command: Command) => string
  // Called with the token the server returns in a response envelope (auth.login / auth.refresh rotate it).
  onToken?: (token: string) => void
  // Called once per UNAUTHORIZED rejection; resolve true to retry the command once (the server never ran it).
  onUnauthorized?: (command: Command) => Promise<boolean>
  // Called when a command refused with data.code step_up_required (#359: the server ran nothing); resolve true once the
  // person stepped up to resend it once.
  onStepUp?: (command: Command, error: WsError) => Promise<boolean>
  // Called each time a socket opens (first connect and every reconnect).
  onOpen?: () => void
  // Commands that must never trigger the unauthorized retry (they are the session lifecycle itself).
  lifecycle?: ReadonlySet<Command>
}

const CONNECT_DEADLINE_MS = 8_000
const BACKOFF_BASE_MS = 500
const BACKOFF_MAX_MS = 15_000

// Per-command client timeouts. A timeout means "no answer yet", not "failed": callers surface it as such and must
// not blindly resend. Every command the daemon registers is in the server-owned contract, which declares its timeout
// (core/usage): the generated table lists the commands whose timeout differs from the common one
// (WS_CONTRACT_DEFAULT_TIMEOUT_MS), so the table in every first load stays small. A command not in the book would be
// listed here after the spread.
const COMMAND_TIMEOUTS: Partial<Record<Command, number>> = {
  ...WS_CONTRACT_TIMEOUTS,
}

export const commandTimeout = (command: Command) => COMMAND_TIMEOUTS[command] ?? WS_CONTRACT_DEFAULT_TIMEOUT_MS

type Listener = (status: ConnectionStatus) => void
type MessageListener = (message: Record<string, unknown>) => void

export class WsClient {
  private socket: WebSocket | null = null
  private status: ConnectionStatus = 'idle'
  private wanted = false
  private attempt = 0
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null
  private readonly pending = new Map<string, Pending>()
  private readonly statusListeners = new Set<Listener>()
  private readonly messageListeners = new Set<MessageListener>()
  private readonly openWaiters = new Set<() => void>()
  private windowHooked = false

  constructor(private readonly options: WsClientOptions) {}

  getStatus = () => this.status

  subscribe = (listener: Listener) => {
    this.statusListeners.add(listener)
    return () => {
      this.statusListeners.delete(listener)
    }
  }

  onMessage(listener: MessageListener) {
    this.messageListeners.add(listener)
    return () => {
      this.messageListeners.delete(listener)
    }
  }

  connect() {
    if (typeof window === 'undefined') return
    this.wanted = true
    this.hookWindow()
    if (this.socket) return
    this.clearReconnect()
    this.open()
  }

  // A new connection now (pending requests fail as disconnected). Sign-in uses it so the socket that signs in is the
  // one whose handshake set the browser's current refresh cookie (#354: a session is only ever the cookie minted at
  // its own handshake, so another tab's later handshake must not leave this one signed in with a different cookie).
  async reconnect(signal?: AbortSignal) {
    if (typeof window === 'undefined') return
    const socket = this.socket
    this.socket = null
    if (socket) {
      socket.onopen = socket.onclose = socket.onmessage = socket.onerror = null
      socket.close()
    }
    this.failAll(new WsError('disconnected', 'Reconnecting'))
    this.wanted = true
    this.hookWindow()
    this.clearReconnect()
    this.attempt = 0
    this.status = 'closed'
    this.open()
    await this.ready(signal)
  }

  // Drops the socket and every pending request. Used on logout and when a share session ends.
  close() {
    this.wanted = false
    this.clearReconnect()
    const socket = this.socket
    this.socket = null
    if (socket) {
      socket.onopen = socket.onclose = socket.onmessage = socket.onerror = null
      socket.close()
    }
    this.failAll(new WsError('disconnected', 'Connection closed'))
    this.setStatus('closed')
  }

  async send<C extends Command>(command: C, payload: Payload<C>, options: SendOptions = {}): Promise<Response<C>> {
    // #359: the operation refused before its mutation, so resending after a step-up runs it exactly once. Weakening an
    // identity check may need two confirmations (settings.update: settings, then the identity check of
    // design/core/identity-gates.md), so a resend refused for the identity family asks once more. identity_check_paused
    // goes to the dialog too, which says how long to wait (it never resolves true).
    let first: unknown
    for (let prompts = 0; ; prompts++) {
      try {
        return await this.sendAuthorized(command, payload, options)
      } catch (error) {
        const prompted = error instanceof WsError && (error.code === 'step_up_required' || error.code === 'identity_check_paused')
        const family = error instanceof WsError ? error.data?.family : undefined
        const again = prompts === 1 && first !== 'identity' && family === 'identity'
        if (!prompted || !this.options.onStepUp || (prompts > 0 && !again)) throw error
        if (prompts === 0) first = family
        if (!(await this.options.onStepUp(command, error))) throw error
      }
    }
  }

  private async sendAuthorized<C extends Command>(command: C, payload: Payload<C>, options: SendOptions): Promise<Response<C>> {
    try {
      return await this.sendOnce(command, payload, options)
    } catch (error) {
      const lifecycle = this.options.lifecycle?.has(command) ?? false
      if (!(error instanceof WsError) || error.kind !== 'unauthorized' || lifecycle || !this.options.onUnauthorized) throw error
      // The router rejected the command before running it, so a single retry after a refresh is always safe.
      if (!(await this.options.onUnauthorized(command))) throw error
      return this.sendOnce(command, payload, options)
    }
  }

  private async sendOnce<C extends Command>(command: C, payload: Payload<C>, options: SendOptions): Promise<Response<C>> {
    if (options.signal?.aborted) throw new WsError('aborted', 'Request cancelled')
    await this.ready(options.signal)
    const socket = this.socket
    if (!socket || socket.readyState !== WebSocket.OPEN) throw new WsError('disconnected', 'Not connected to the server')

    const requestId = randomId()
    const token = this.options.token?.(command) ?? ''
    const timeoutMs = options.timeoutMs ?? commandTimeout(command)

    return new Promise<Response<C>>((resolve, reject) => {
      const onAbort = () => settle(new WsError('aborted', 'Request cancelled'))
      const settle = (error: WsError | null, data?: unknown) => {
        const entry = this.pending.get(requestId)
        if (!entry) return
        this.pending.delete(requestId)
        entry.cleanup()
        if (error) reject(error)
        else resolve(data as Response<C>)
      }
      const timer = setTimeout(
        () => settle(new WsError('timeout', 'The server has not answered yet. It may still be working on this.')),
        timeoutMs,
      )
      this.pending.set(requestId, {
        command,
        resolve: data => settle(null, data),
        reject: error => settle(error),
        timer,
        cleanup: () => {
          clearTimeout(timer)
          options.signal?.removeEventListener('abort', onAbort)
        },
      })
      options.signal?.addEventListener('abort', onAbort, { once: true })

      try {
        socket.send(JSON.stringify({ command, payload, requestId, token }))
      } catch {
        settle(new WsError('disconnected', 'Unable to reach the server'))
      }
    })
  }

  private ready(signal?: AbortSignal): Promise<void> {
    if (this.status === 'open') return Promise.resolve()
    this.connect()
    return new Promise((resolve, reject) => {
      const done = (error?: WsError) => {
        clearTimeout(timer)
        this.openWaiters.delete(onOpen)
        signal?.removeEventListener('abort', onAbort)
        if (error) reject(error)
        else resolve()
      }
      const onOpen = () => done()
      const onAbort = () => done(new WsError('aborted', 'Request cancelled'))
      const timer = setTimeout(() => done(new WsError('disconnected', 'Cannot reach the Vaulthalla server')), CONNECT_DEADLINE_MS)
      this.openWaiters.add(onOpen)
      signal?.addEventListener('abort', onAbort, { once: true })
    })
  }

  private open() {
    this.setStatus(this.attempt > 0 ? 'reconnecting' : 'connecting')
    let socket: WebSocket
    try {
      socket = new WebSocket(getWebsocketUrl(this.options.path))
    } catch {
      this.scheduleReconnect()
      return
    }
    this.socket = socket

    socket.onopen = () => {
      if (socket !== this.socket) return
      this.attempt = 0
      this.setStatus('open')
      for (const waiter of [...this.openWaiters]) waiter()
      this.options.onOpen?.()
    }

    socket.onclose = () => {
      if (socket !== this.socket) return
      this.socket = null
      this.failAll(new WsError('disconnected', 'Connection to the server was lost'))
      if (this.wanted) this.scheduleReconnect()
      else this.setStatus('closed')
    }

    socket.onmessage = event => {
      if (socket !== this.socket) return
      this.handleMessage(event.data)
    }
  }

  private handleMessage(raw: unknown) {
    if (typeof raw !== 'string') return
    let message: Record<string, unknown>
    try {
      message = JSON.parse(raw)
    } catch {
      return
    }

    if (typeof message.token === 'string' && message.token) this.options.onToken?.(message.token)

    const requestId = typeof message.requestId === 'string' ? message.requestId : null
    const entry = requestId ? this.pending.get(requestId) : undefined
    if (!entry) {
      for (const listener of this.messageListeners) listener(message)
      return
    }

    const error = wsErrorFromMessage(message)
    if (error) entry.reject(error)
    else entry.resolve(message.data ?? {})
  }

  private failAll(error: WsError) {
    for (const entry of [...this.pending.values()]) entry.reject(error)
    this.pending.clear()
  }

  private scheduleReconnect() {
    this.clearReconnect()
    this.setStatus('reconnecting')
    const ceiling = Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** this.attempt)
    const delay = Math.round(ceiling / 2 + Math.random() * (ceiling / 2))
    this.attempt += 1
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = null
      if (this.wanted && !this.socket) this.open()
    }, delay)
  }

  private clearReconnect() {
    if (this.reconnectTimer) clearTimeout(this.reconnectTimer)
    this.reconnectTimer = null
  }

  // Reconnect immediately when the network or the tab comes back instead of waiting out the backoff.
  private hookWindow() {
    if (this.windowHooked || typeof window === 'undefined') return
    this.windowHooked = true
    const kick = () => {
      if (!this.wanted || this.socket) return
      this.attempt = 0
      this.clearReconnect()
      this.open()
    }
    window.addEventListener('online', kick)
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') kick()
    })
  }

  private setStatus(status: ConnectionStatus) {
    if (this.status === status) return
    this.status = status
    for (const listener of this.statusListeners) listener(status)
  }
}

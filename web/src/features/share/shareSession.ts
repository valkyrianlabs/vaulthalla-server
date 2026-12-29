'use client'

import { create } from 'zustand'
import { WsClient } from '@/lib/ws/client'
import { errorMessage, isWsError } from '@/lib/ws/errors'
import { splitToken } from '@/features/share/shareLocation'
import type { PublicShare, ShareStatus } from '@/models/linkShare'

interface ShareSessionState {
  status: ShareStatus
  publicToken: string | null
  sessionId: string | null
  sessionToken: string | null
  challengeId: string | null
  share: PublicShare | null
  error: string | null
  // They have just confirmed their address: what they came for starts by itself, once (DownloadOnly).
  justConfirmed: boolean
}

export const useShareSession = create<ShareSessionState>(() => ({
  status: 'idle',
  publicToken: null,
  sessionId: null,
  sessionToken: null,
  challengeId: null,
  share: null,
  error: null,
  justConfirmed: false,
}))

let openSeq = 0

// The files are on a linked server that can't be reached right now. The link is good all the same.
const isAway = (error: unknown) => isWsError(error, 'disconnected', 'timeout') || (isWsError(error) && error.code === 'proxy_away')

// Who confirmed their address stays let in for as long as the tab is open, reloads included.
const remembered = (publicToken: string) => `vh.share.${publicToken}`
const recall = (publicToken: string) => {
  try {
    return sessionStorage.getItem(remembered(publicToken)) ?? undefined
  } catch {
    return undefined // no storage: a reload asks for a new code
  }
}

// The anonymous recipient's socket. A reconnect lands on a fresh server session, so the first refusal after one
// re-opens the share (the share_refresh cookie restores an email-verified session) and retries once.
export const shareApi = new WsClient({
  path: '/ws/share',
  onUnauthorized: async () => {
    const token = useShareSession.getState().publicToken
    if (!token) return false
    await openShare(token)
    return useShareSession.getState().status === 'ready'
  },
})

// `publicToken` as it stands in the link: the token, and the linked server's node id when its files are there. `quiet` keeps the
// page as it is until the answer is there; `stay` also when nobody answers, because an upload is running and goes on once the server is
// back. Whether they are in.
export const openShare = async (publicToken: string, { quiet = false, stay = false } = {}) => {
  const seq = ++openSeq
  const { token, via } = splitToken(publicToken)
  // Opened before on this page: the same visit goes on, so that an upload that broke off finds what it has already sent.
  const { publicToken: opened, sessionToken } = useShareSession.getState()
  const visit = recall(publicToken) ?? ((opened === publicToken && sessionToken) || undefined)
  useShareSession.setState(quiet ? { publicToken, error: null } : { status: 'opening', publicToken, error: null })
  try {
    const response = await shareApi.send('share.session.open', { public_token: token, via, session_token: visit })
    if (seq !== openSeq) return useShareSession.getState().status === 'ready'
    useShareSession.setState({
      status: response.status,
      sessionId: response.session_id,
      sessionToken: response.session_token,
      share: response.share,
      error: null,
      ...(response.status === 'ready' ? { challengeId: null } : {}),
    })
    return response.status === 'ready'
  } catch (error) {
    if (seq !== openSeq || (stay && isAway(error))) return false
    const message = errorMessage(error, 'This share link could not be opened')
    const lower = message.toLowerCase()
    useShareSession.setState({
      status: via && isAway(error) ? 'away' : lower.includes('revoked') ? 'revoked' : lower.includes('expired') ? 'expired' : 'error',
      error: message,
    })
    return false
  }
}

// The server forgets a recipient when their socket closes (a laptop that slept, a restart), and refuses their transfers
// with 401 until the link is opened again. False when that takes the recipient: the page then shows what (a code by
// email, or that the link has ended).
export const reopenShare = (publicToken: string, { stay = false } = {}) => openShare(publicToken, { quiet: true, stay })

export const startEmailChallenge = async (email: string) => {
  const { publicToken, sessionToken } = useShareSession.getState()
  const { token, via } = splitToken(publicToken ?? '')
  const response = await shareApi.send('share.email.challenge.start', {
    email,
    public_token: token || undefined,
    via,
    session_token: sessionToken ?? undefined,
  })
  useShareSession.setState({
    status: 'email_required',
    sessionId: response.session_id,
    sessionToken: response.session_token ?? sessionToken,
    challengeId: response.challenge_id,
    share: response.share,
    error: null,
  })
}

export const confirmEmailChallenge = async (code: string) => {
  const { challengeId, sessionId, sessionToken, publicToken } = useShareSession.getState()
  if (!challengeId || !sessionId || !sessionToken || !publicToken) throw new Error('Start the email check first')
  const { token, via } = splitToken(publicToken)
  const response = await shareApi.send('share.email.challenge.confirm', {
    challenge_id: challengeId,
    session_id: sessionId,
    session_token: sessionToken,
    code,
    ...(via ? { public_token: token, via } : {}),
  })
  if (!response.verified) return useShareSession.setState({ status: response.status, sessionId: response.session_id, error: null })
  try {
    sessionStorage.setItem(remembered(publicToken), sessionToken)
  } catch {
    // As above.
  }
  // What it leads to is only said to somebody who is in, so the page asks again.
  useShareSession.setState({ justConfirmed: true })
  await openShare(publicToken, { quiet: true })
}

'use client'

import React, { useCallback, useEffect, useState, useSyncExternalStore } from 'react'
import { ClockIcon, ServerIcon } from '@/components/ui/icons'
import { Button } from '@/components/ui/Button'
import { Spinner } from '@/components/ui/Spinner'
import { WsClient } from '@/lib/ws/client'
import { errorMessage, isWsError } from '@/lib/ws/errors'
import type { WsModels } from '@/util/generated/wsContract'
import { toContents } from '@/features/packages/model'
import { ClosedCard, EmailGateCard, RecipientCard, RecipientFrame, type Gate } from '@/features/packages/RecipientView'

type Wire = WsModels['PackageForRecipient']
type View =
  | { step: 'opening' }
  | { step: 'gate'; gate: Gate; challenge?: { id: string; session: string } }
  | { step: 'ready'; pack: Wire }
  | { step: 'over' }
  | { step: 'failed'; text: string }

const subscribeHash = (onChange: () => void) => {
  window.addEventListener('hashchange', onChange)
  return () => window.removeEventListener('hashchange', onChange)
}

const AWAY = 'It can’t be reached at the moment. Your link still works: try again in a little while.'

const isOver = (error: unknown) => isWsError(error) && error.code === 'package_unavailable'
const isAway = (error: unknown) => isWsError(error, 'disconnected', 'timeout') || (isWsError(error) && error.code === 'package_server_away')

// Who confirmed their address stays let in for as long as the tab is open.
const remembered = (token: string) => `vh.package.${token}`

// The page behind a package's link. Its token is in the URL fragment, so it never reaches a server's access log; nothing
// about the package is shown, or even asked for, before the server says who opened it may see it.
export const RecipientPage = () => {
  const hash = useSyncExternalStore(subscribeHash, () => window.location.hash, () => null)
  if (hash === null) return <RecipientFrame className="min-h-dvh">{null}</RecipientFrame>
  // "#<token>", or "#<token>.<node id>" when the files are on a linked server of this one.
  const [token, via] = hash.slice(1).split('.', 2)
  return <RecipientFrame className="min-h-dvh">{token ? <Opened key={hash} token={token} via={via} /> : <Over />}</RecipientFrame>
}

// A share link that is just a download, at a server that only hands it out: the same page, in a share link's words.
export const SharedThroughServer = ({ token, via }: { token: string; via: string }) => (
  <RecipientFrame className="min-h-dvh">
    <Opened key={`${token}.${via}`} token={token} via={via} kind="share_link" />
  </RecipientFrame>
)

const Opened = ({ token, via, kind }: { token: string; via?: string; kind?: 'share_link' }) => {
  const [ws] = useState(() => new WsClient({ path: '/ws/share' }))
  const [view, setView] = useState<View>({ step: 'opening' })
  const [started, setStarted] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)

  const open = useCallback(async () => {
    try {
      const session = sessionStorage.getItem(remembered(token)) ?? undefined
      const answer = await ws.send('package.public.open', { token, via, kind, ...(session ? { session_token: session } : {}) })
      setView(answer.package ? { step: 'ready', pack: answer.package } : { step: 'gate', gate: { step: 'email' } })
    } catch (err) {
      setView(isOver(err) ? { step: 'over' } : { step: 'failed', text: isAway(err) ? AWAY : errorMessage(err) })
    }
  }, [token, via, kind, ws])

  useEffect(() => {
    ws.connect()
    void open()
    return () => ws.close()
  }, [ws, open])

  const attempt = async (work: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await work()
    } catch (err) {
      if (isOver(err)) setView({ step: 'over' })
      else setError(err)
    } finally {
      setBusy(false)
    }
  }

  const sendCode = (email: string) =>
    attempt(async () => {
      const sent = await ws.send('package.public.code', { token, via, kind, email })
      setView({ step: 'gate', gate: { step: 'code', email }, challenge: { id: sent.challenge_id, session: sent.session_token } })
    })

  const confirm = (code: string, challenge: { id: string; session: string }) =>
    attempt(async () => {
      const answer = await ws.send('package.public.confirm', { token, via, kind, session_token: challenge.session, challenge_id: challenge.id, code: code.replace(/\D/g, '') })
      sessionStorage.setItem(remembered(token), challenge.session)
      if (!answer.package) return
      setView({ step: 'ready', pack: answer.package })
      // Whoever confirmed their address for a link that is just a download has pressed enough.
      if (kind) {
        setStarted(true)
        window.location.assign(answer.package.download_path)
      }
    })

  switch (view.step) {
    case 'opening':
      return <Spinner className="mx-auto size-7" />
    case 'over':
      return <Over />
    case 'failed':
      return (
        <ClosedCard
          icon={ServerIcon}
          title="Not available right now"
          text={view.text}
          action={
            <Button
              onClick={() => {
                setView({ step: 'opening' })
                void open()
              }}>
              Try again
            </Button>
          }
        />
      )
    case 'gate':
      return (
        <EmailGateCard
          gate={view.gate}
          shareLink={Boolean(kind)}
          busy={busy}
          error={error}
          onEmail={email => void sendCode(email)}
          onCode={code => view.challenge && void confirm(code, view.challenge)}
          onBack={() => {
            setError(null)
            setView({ step: 'gate', gate: { step: 'email' } })
          }}
        />
      )
    case 'ready': {
      const { pack } = view
      const contents = toContents(pack.items)
      return (
        <RecipientCard
          pack={{ ...pack, contents, size: pack.size_bytes }}
          shareLink={Boolean(kind)}
          single={contents.length === 1 && contents[0].kind === 'file' && contents[0].name === pack.filename}
          href={pack.download_path}
          started={started}
          onDownload={() => setStarted(true)}
        />
      )
    }
  }
}

const Over = () => (
  <ClosedCard icon={ClockIcon} title="This one isn’t available" text="Its time may be up, or the person who sent it ended or replaced it. Ask them if you still need the files." />
)

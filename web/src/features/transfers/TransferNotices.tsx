'use client'

import { useEffect } from 'react'
import { api } from '@/lib/session'
import { invalidate } from '@/lib/query'
import { notify } from '@/components/ui/Toast'
import { noticeText, type TransferNotice } from '@/features/transfers/model'

const SEEN = 'vh.transfers.seen'
// After a while away, that many are told one by one.
const EACH = 3

const tell = (notice: TransferNotice) => {
  const { title, text } = noticeText(notice)
  if (notice.kind === 'complete') notify.success(title, text)
  else notify.info(title, text)
}

// Tells whoever is signed in what became of downloads of their links and gifts: as it happens, and on opening the console
// what they missed since it was open last.
export const TransferNotices = () => {
  useEffect(() => {
    let live = true
    const catchUp = async () => {
      const seen = Number(localStorage.getItem(SEEN))
      const { notices, now } = await api.send('share.transfer.notices', { since: seen || Math.floor(Date.now() / 1000), limit: 100 })
      if (!live) return
      localStorage.setItem(SEEN, String(now))
      if (notices.length <= EACH) notices.forEach(tell)
      else notify.info(`${notices.length} things happened to downloads of your links`, 'See Shares and Gifts.')
    }
    catchUp().catch(() => undefined)
    const off = api.onMessage(message => {
      if (message.command !== 'share.transfer.noticed') return
      const { notice } = message.data as { notice: TransferNotice }
      localStorage.setItem(SEEN, String(notice.at))
      tell(notice)
      void invalidate('share.link.list', 'package.list', 'share.transfer.list')
    })
    return () => {
      live = false
      off()
    }
  }, [])
  return null
}

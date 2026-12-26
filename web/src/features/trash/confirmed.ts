import { confirm, type ConfirmRequest } from '@/components/ui/Confirm'
import { isWsError } from '@/lib/ws/errors'

// Asks the daemon without a confirmation first: where it wants one (`code`), its own words are the question, because it
// knows what goes for good and what a bucket still bills. False: the person said no.
export const confirmed = async (
  code: string,
  question: Omit<ConfirmRequest, 'description'>,
  run: (confirm: boolean) => Promise<unknown>,
) => {
  try {
    await run(false)
    return true
  } catch (e) {
    if (!isWsError(e, 'needs_confirmation') || e.code !== code) throw e
    if (!(await confirm({ ...question, description: e.message }))) return false
    await run(true)
    return true
  }
}

import { BucketIcon, HardDriveIcon, NetworkWiredIcon, ShieldHalvedIcon, SlidersIcon, WavePulseIcon } from '@/components/ui/icons'
import type { GroupId } from '@/features/settings/groups'

export const GROUP_ICONS: Record<GroupId, React.ComponentType<React.SVGProps<SVGSVGElement>>> = {
  network: NetworkWiredIcon,
  security: ShieldHalvedIcon,
  storage: HardDriveIcon,
  connections: BucketIcon,
  monitoring: WavePulseIcon,
  advanced: SlidersIcon,
}

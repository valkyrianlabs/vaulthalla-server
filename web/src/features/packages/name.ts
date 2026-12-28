// What the feature is called, in one place. The code, the wire and the database say "package".
export const NAME = {
  one: 'gift',
  many: 'gifts',
  One: 'Gift',
  Many: 'Gifts',
  href: '/gifts',
}

// The permission it takes to let a linked server hand out a link or a gift (Proxy Mirror, vault.fs.*.share.through_server), as the role
// editor calls it.
export const THROUGH_SERVER = 'Share through a linked server'

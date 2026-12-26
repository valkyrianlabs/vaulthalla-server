// What the feature is called, in one place. The code, the wire and the database say "package".
export const NAME = {
  one: 'gift',
  many: 'gifts',
  One: 'Gift',
  Many: 'Gifts',
  href: '/gifts',
}

// The permission it takes to let a linked server hand one out (vault.fs.*.share.through_server), as the role editor calls it.
export const THROUGH_SERVER = `Send ${NAME.many} through a linked server`

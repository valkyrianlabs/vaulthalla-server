// The database was a section of the Storage page until it got its own. The server's links and old bookmarks still name that place.
export const movedHref = (href: string) => (href === '/health/storage#database' ? '/health/database' : href)
